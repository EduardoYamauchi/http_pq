import 'dart:typed_data';

import 'errors.dart';
import 'internal/base64.dart';
import 'internal/bytes.dart';
import 'internal/digest.dart';
import 'internal/outgoing.dart';
import 'internal/sealing.dart';
import 'internal/signature.dart';
import 'internal/structured_fields.dart';
import 'keys.dart';
import 'message.dart';
import 'transport.dart';

/// Length of the nonce of a request in bytes, before it is encoded.
const int _nonceLength = 16;

/// Signs and seals requests, and verifies and opens their responses.
///
/// The client holds its own ML-DSA-87 signing key and the public keys of
/// one server, which the application obtained beforehand and trusts. There
/// is no key discovery and no trust on first use.
///
/// ```dart
/// final client = PqClient(
///   signingKey: clientKey,
///   keyId: 'client-1',
///   serverPublicKey: serverSigningPublicKey,
///   serverSealingPublicKey: serverSealingPublicKey,
/// );
/// final response = await client.post(
///   Uri.parse('https://api.example/orders'),
///   utf8.encode('{"item":42}'),
///   headers: {'content-type': 'application/json'},
/// );
/// client.close();
/// ```
///
/// TLS is not changed. The connection is the platform's HTTPS, and this
/// class protects the request and the response inside it.
final class PqClient {
  /// Creates a client.
  ///
  /// [signingKey] signs the requests, and [keyId] is the name under which
  /// the server knows its public key.
  ///
  /// [serverPublicKey] is the ML-DSA-87 public key that responses must
  /// verify under. To rotate the signing key of the server, give
  /// [serverPublicKeys] instead: the public keys the client accepts, by the
  /// name under which the server signs. A response must then name one of
  /// them in its `keyid` and verify under it. Give exactly one of the two.
  ///
  /// [serverSealingPublicKey] is the ML-KEM-1024 public key of the server.
  /// When it is given, the content of every request is sealed for it, and
  /// the content of every response must be sealed in return. When it is
  /// `null`, messages are signed and their content travels in the clear
  /// inside TLS. [sealingKeyId] is the number, from 0 to 255, under which
  /// the server knows its sealing key.
  ///
  /// A signature is valid for [validity] from the moment the request is
  /// protected. [clockSkew] is how far the clock of the server may differ
  /// when the time window of a response is checked.
  ///
  /// [transport] performs the HTTP exchange. The default uses `HttpClient`
  /// of `dart:io` where that exists and `fetch` in a browser. [clock]
  /// replaces the system clock in tests.
  ///
  /// Throws [ArgumentError] if a key has the wrong length, if neither or
  /// both of [serverPublicKey] and [serverPublicKeys] are given, if
  /// [serverPublicKeys] is empty or holds a name that is not a valid key
  /// name, if the sealing
  /// key fails the check that FIPS 203 requires of an encapsulation key, or
  /// if an argument is out of range.
  PqClient({
    required PqSigningKey signingKey,
    required String keyId,
    Uint8List? serverPublicKey,
    Map<String, Uint8List>? serverPublicKeys,
    Uint8List? serverSealingPublicKey,
    int sealingKeyId = 0,
    Duration validity = const Duration(seconds: 60),
    Duration clockSkew = const Duration(seconds: 60),
    PqTransport? transport,
    DateTime Function()? clock,
  }) : _signingKey = signingKey,
       _keyId = keyId,
       _serverPublicKey = serverPublicKey == null
           ? null
           : Uint8List.fromList(serverPublicKey),
       _serverPublicKeys = serverPublicKeys == null
           ? null
           : {
               for (final MapEntry(:key, :value) in serverPublicKeys.entries)
                 key: Uint8List.fromList(value),
             },
       _serverSealingPublicKey = serverSealingPublicKey == null
           ? null
           : Uint8List.fromList(serverSealingPublicKey),
       _sealingKeyId = sealingKeyId,
       _validity = validity,
       _clockSkew = clockSkew,
       _transport = transport,
       _clock = clock ?? DateTime.now {
    checkKeyId(keyId);
    if ((serverPublicKey == null) == (serverPublicKeys == null)) {
      throw ArgumentError(
        'Give exactly one of serverPublicKey and serverPublicKeys',
      );
    }
    if (serverPublicKey != null &&
        serverPublicKey.length != PqSigningKey.publicKeyLength) {
      throw ArgumentError.value(
        serverPublicKey.length,
        'serverPublicKey',
        'Must be ${PqSigningKey.publicKeyLength} bytes long',
      );
    }
    if (serverPublicKeys != null) {
      if (serverPublicKeys.isEmpty) {
        throw ArgumentError.value(
          serverPublicKeys,
          'serverPublicKeys',
          'Must hold at least one key',
        );
      }
      serverPublicKeys.forEach((id, key) {
        checkKeyId(id);
        if (key.length != PqSigningKey.publicKeyLength) {
          throw ArgumentError.value(
            key.length,
            'serverPublicKeys',
            'The key of $id must be ${PqSigningKey.publicKeyLength} bytes '
                'long',
          );
        }
      });
    }
    if (serverSealingPublicKey != null) {
      if (serverSealingPublicKey.length != PqSealingKey.publicKeyLength) {
        throw ArgumentError.value(
          serverSealingPublicKey.length,
          'serverSealingPublicKey',
          'Must be ${PqSealingKey.publicKeyLength} bytes long',
        );
      }
      if (!isValidSealingPublicKey(serverSealingPublicKey)) {
        throw ArgumentError.value(
          serverSealingPublicKey,
          'serverSealingPublicKey',
          'Not a valid ML-KEM-1024 public key',
        );
      }
    }
    if (sealingKeyId < 0 || sealingKeyId > 255) {
      throw ArgumentError.value(
        sealingKeyId,
        'sealingKeyId',
        'Must be from 0 to 255',
      );
    }
    if (validity.inSeconds < 1) {
      throw ArgumentError.value(
        validity,
        'validity',
        'Must be at least a second',
      );
    }
    if (clockSkew.isNegative) {
      throw ArgumentError.value(clockSkew, 'clockSkew', 'Must not be negative');
    }
  }

  final PqSigningKey _signingKey;
  final String _keyId;
  final Uint8List? _serverPublicKey;
  final Map<String, Uint8List>? _serverPublicKeys;
  final Uint8List? _serverSealingPublicKey;
  final int _sealingKeyId;
  final Duration _validity;
  final Duration _clockSkew;
  final DateTime Function() _clock;
  PqTransport? _transport;

  /// Whether this client seals the content of its requests.
  bool get seals => _serverSealingPublicKey != null;

  /// Signs [request], and seals its content if this client [seals].
  ///
  /// Returns a [PqExchange] with the request to put on the wire and the
  /// means to open its response. Use this method to send the request with
  /// an HTTP client of your own. Otherwise call [send].
  ///
  /// Every header field of [request] is covered by the signature. With
  /// sealing, the content and the `content-type` field are encrypted. The
  /// method, the address and the other header fields are signed and stay
  /// readable.
  ///
  /// Throws [ArgumentError] if the request cannot be protected: a method
  /// that is not a token, an address that is not an absolute `http` or
  /// `https` address, a header value outside printable ASCII, or one of the
  /// header fields this package writes itself (`signature`,
  /// `signature-input`, `content-digest`, `content-length`,
  /// `http-pq-encapsulation`, `host`, `connection`, `transfer-encoding`).
  PqExchange protect(PqRequest request) {
    checkOutgoingRequest(request);
    final headers = Map.of(request.headers);
    var body = request.body;
    ResponseKeys? keys;

    final sealingKey = _serverSealingPublicKey;
    if (sealingKey != null) {
      final (encapsulated, responseKeys) = sealRequest(
        keyId: _sealingKeyId,
        recipientPublicKey: sealingKey,
        signerPublicKey: _signingKey.publicKey,
        content: SealedContent(headers.remove('content-type') ?? '', body),
      );
      keys = responseKeys;
      if (body.isEmpty) {
        // A request without content stays without content, so that GET
        // and HEAD work everywhere. The encapsulation travels in a field.
        headers[encapsulationHeader] = serializeSfBareItem(
          SfBytes(encapsulated),
        );
      } else {
        headers['content-type'] = sealedRequestMediaType;
        body = encapsulated;
      }
    }
    headers['content-digest'] = contentDigestOf(body);

    final created = secondsSinceEpoch(_clock);
    final parameters = SfInnerList(
      [
        component('@method'),
        component('@target-uri'),
        for (final name in sortedNames(headers)) component(name),
      ],
      {
        'created': SfInteger(created),
        'expires': SfInteger(created + _validity.inSeconds),
        'nonce': SfString(base64UrlEncode(secureRandomBytes(_nonceLength))),
        'keyid': SfString(_keyId),
        'alg': const SfString(signatureAlgorithm),
        'tag': const SfString(signatureTag),
      },
    );
    final unsigned = PqRequest(
      request.method,
      request.uri,
      headers: headers,
      body: body,
    );
    final (signatureInput, signature) = signMessage(
      parameters,
      _signingKey,
      request: unsigned,
    );
    headers['signature-input'] = signatureInput;
    headers['signature'] = signature;

    return PqExchange._(
      PqRequest(request.method, request.uri, headers: headers, body: body),
      keys,
      _serverPublicKey,
      _serverPublicKeys,
      _clockSkew,
      _clock,
    );
  }

  /// Protects [request], sends it and returns the verified response.
  ///
  /// The returned response holds the status code, the content, opened if
  /// it was sealed, and those header fields that the signature of the
  /// server covers. Header fields that are not signed are left out.
  ///
  /// Throws [PqException] if the exchange fails or the response is
  /// rejected, and [ArgumentError] as [protect] does.
  Future<PqResponse> send(PqRequest request) async {
    final exchange = protect(request);
    final transport = _transport ??= PqTransport();
    return exchange.open(await transport.send(exchange.request));
  }

  /// Sends a GET request to [uri] with the header fields [headers].
  ///
  /// See [send].
  Future<PqResponse> get(Uri uri, {Map<String, String>? headers}) =>
      send(PqRequest('GET', uri, headers: headers));

  /// Sends a POST request to [uri] with the content [body] and the header
  /// fields [headers], which should name the `content-type`.
  ///
  /// See [send].
  Future<PqResponse> post(
    Uri uri,
    Uint8List body, {
    Map<String, String>? headers,
  }) => send(PqRequest('POST', uri, headers: headers, body: body));

  /// Releases the connections of the transport.
  void close() {
    _transport?.close();
    _transport = null;
  }
}

/// A protected request and the means to verify and open its response.
///
/// A [PqClient] creates it. An exchange belongs to one request: the
/// response to another request does not verify with it.
final class PqExchange {
  PqExchange._(
    this.request,
    this._keys,
    this._serverPublicKey,
    this._serverPublicKeys,
    this._clockSkew,
    this._clock,
  );

  /// The request as it goes on the wire: signed, and sealed if the client
  /// seals. Send its method, address, header fields and content unchanged.
  final PqRequest request;

  final ResponseKeys? _keys;
  final Uint8List? _serverPublicKey;
  final Map<String, Uint8List>? _serverPublicKeys;
  final Duration _clockSkew;
  final DateTime Function() _clock;

  /// Verifies the response [wire] to [request] and opens its content.
  ///
  /// The response must carry a signature of the server that covers the
  /// status code, its `content-digest`, and the method, the address, the
  /// digest and the signature parameters of [request]. If the content of
  /// the request was sealed, content in the response must be sealed too.
  ///
  /// Returns the response with the opened content and with the header
  /// fields that the signature covers.
  ///
  /// Throws [PqException] if the response is rejected.
  PqResponse open(PqResponse wire) {
    final ParsedSignature signature;
    try {
      signature = parseSignature(wire.headers);
    } on PqException catch (e) {
      if (e.reason != PqFailure.missingSignature) rethrow;
      throw PqException(
        PqFailure.missingSignature,
        'The response with status ${wire.statusCode} carries no signature '
        'of this package.',
      );
    }
    requireCoverage(signature, [
      component('@status'),
      component('content-digest'),
      requestComponent('@method'),
      requestComponent('@target-uri'),
      requestComponent('content-digest'),
      requestSignatureInputComponent(signatureLabel),
    ]);
    requireTimeWindow(
      signature,
      now: secondsSinceEpoch(_clock),
      clockSkew: _clockSkew,
    );
    final serverKey = _serverPublicKey ?? _serverPublicKeys![signature.keyId];
    if (serverKey == null) {
      throw const PqException(
        PqFailure.unknownKey,
        'The response names a key of the server that is not configured.',
      );
    }
    verifySignature(signature, serverKey, request: request, response: wire);
    verifyContentDigest(wire.headers['content-digest'], wire.body);

    final headers = <String, String>{
      for (final name in signature.coveredFields)
        if (name != 'content-digest') name: wire.headers[name]!,
    };
    var body = wire.body;
    final keys = _keys;
    if (headers['content-type'] == sealedResponseMediaType) {
      final content = keys == null ? null : openResponse(keys, body);
      if (content == null) {
        throw const PqException(
          PqFailure.openFailed,
          'The sealed content of the response does not open.',
        );
      }
      body = content.content;
      if (content.mediaType.isEmpty) {
        headers.remove('content-type');
      } else {
        headers['content-type'] = content.mediaType;
      }
    } else if (keys != null && body.isNotEmpty) {
      throw const PqException(
        PqFailure.sealingRequired,
        'The request was sealed and the content of the response is not.',
      );
    }
    return PqResponse(wire.statusCode, headers: headers, body: body);
  }
}
