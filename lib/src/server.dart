import 'dart:typed_data';

import 'errors.dart';
import 'internal/digest.dart';
import 'internal/outgoing.dart';
import 'internal/sealing.dart';
import 'internal/signature.dart';
import 'internal/structured_fields.dart';
import 'keys.dart';
import 'message.dart';
import 'nonce_store.dart';

/// Verifies and opens requests, and signs and seals their responses.
///
/// The class does not depend on an HTTP framework. Hand it the request as
/// it arrived, as a [PqRequest], and send the [PqResponse] it returns.
/// `PqHttpAdapter` of `package:http_pq/io.dart` does both for the
/// `HttpServer` of `dart:io`.
///
/// ```dart
/// final server = PqServer(
///   signingKey: serverSigningKey,
///   keyId: 'server-1',
///   clientKeys: {'client-1': clientPublicKey},
///   sealingKeys: {0: serverSealingKey},
/// );
/// final accepted = await server.open(wireRequest);
/// final wireResponse = accepted.respond(
///   PqResponse(200, body: utf8.encode('done')),
/// );
/// ```
final class PqServer {
  /// Creates a server.
  ///
  /// [signingKey] signs the responses under the name [keyId].
  ///
  /// [clientKeys] holds the ML-DSA-87 public keys of the clients whose
  /// requests are accepted, by key identifier. A request signed by any
  /// other key is rejected.
  ///
  /// [sealingKeys] holds the ML-KEM-1024 keys that sealed requests are
  /// opened with, by a number from 0 to 255. Several keys allow a
  /// rotation.
  ///
  /// With [requireSealing], a request whose content is not sealed is
  /// rejected. The default is to require sealing when [sealingKeys] is
  /// not empty.
  ///
  /// [nonceStore] remembers the nonces of accepted requests. The default
  /// is a [MemoryNonceStore], which fits one process.
  ///
  /// A request is rejected if its signature is valid for longer than
  /// [maxValidity], or if it is outside its time window by more than
  /// [clockSkew]. Responses are signed with a validity of
  /// [responseValidity]. [clock] replaces the system clock in tests.
  ///
  /// Throws [ArgumentError] if a key has the wrong length or an argument is
  /// out of range.
  PqServer({
    required PqSigningKey signingKey,
    required String keyId,
    required Map<String, Uint8List> clientKeys,
    Map<int, PqSealingKey> sealingKeys = const {},
    bool? requireSealing,
    NonceStore? nonceStore,
    Duration maxValidity = const Duration(minutes: 5),
    Duration clockSkew = const Duration(seconds: 60),
    Duration responseValidity = const Duration(seconds: 60),
    DateTime Function()? clock,
  }) : _signingKey = signingKey,
       _keyId = keyId,
       _clientKeys = {
         for (final MapEntry(:key, :value) in clientKeys.entries)
           key: Uint8List.fromList(value),
       },
       _decapsulationKeys = {
         for (final MapEntry(:key, :value) in sealingKeys.entries)
           key: decapsulationKeyOf(value),
       },
       requireSealing = requireSealing ?? sealingKeys.isNotEmpty,
       _nonceStore = nonceStore ?? MemoryNonceStore(clock: clock),
       _maxValidity = maxValidity,
       _clockSkew = clockSkew,
       _responseValidity = responseValidity,
       _clock = clock ?? DateTime.now {
    checkKeyId(keyId);
    clientKeys.forEach((id, key) {
      checkKeyId(id);
      if (key.length != PqSigningKey.publicKeyLength) {
        throw ArgumentError.value(
          key.length,
          'clientKeys',
          'The key "$id" must be ${PqSigningKey.publicKeyLength} bytes long',
        );
      }
    });
    for (final id in sealingKeys.keys) {
      if (id < 0 || id > 255) {
        throw ArgumentError.value(id, 'sealingKeys', 'Must be from 0 to 255');
      }
    }
    if (this.requireSealing && sealingKeys.isEmpty) {
      throw ArgumentError.value(
        requireSealing,
        'requireSealing',
        'Sealing cannot be required without a sealing key',
      );
    }
    if (maxValidity.inSeconds < 1) {
      throw ArgumentError.value(
        maxValidity,
        'maxValidity',
        'Must be at least a second',
      );
    }
    if (responseValidity.inSeconds < 1) {
      throw ArgumentError.value(
        responseValidity,
        'responseValidity',
        'Must be at least a second',
      );
    }
    if (clockSkew.isNegative) {
      throw ArgumentError.value(clockSkew, 'clockSkew', 'Must not be negative');
    }
  }

  final PqSigningKey _signingKey;
  final String _keyId;
  final Map<String, Uint8List> _clientKeys;
  final Map<int, Uint8List> _decapsulationKeys;
  final NonceStore _nonceStore;
  final Duration _maxValidity;
  final Duration _clockSkew;
  final Duration _responseValidity;
  final DateTime Function() _clock;

  /// Whether a request whose content is not sealed is rejected.
  final bool requireSealing;

  /// Verifies the request [wire] and opens its content.
  ///
  /// [wire] is the request as it arrived: the method, the absolute address
  /// the client used, every header field and the content. The checks run
  /// in this order, and the first that fails ends them:
  ///
  /// 1. There is exactly one signature with the tag of this package, with
  ///    the parameters `created`, `expires`, `keyid` and `nonce`.
  /// 2. It covers `@method`, `@target-uri` and `content-digest`.
  /// 3. The current time is inside its time window.
  /// 4. Its key identifier names a configured client key.
  /// 5. The ML-DSA-87 signature verifies under that key.
  /// 6. The content matches the `content-digest` field.
  /// 7. The nonce was not seen before. It is remembered from here on.
  /// 8. The sealed content, if any, opens.
  ///
  /// Returns the accepted request. Its [PqAcceptedRequest.request] holds
  /// the opened content and only those header fields that the signature
  /// covers.
  ///
  /// Throws [PqException] if the request is rejected. Never throws
  /// anything else for any [wire].
  Future<PqAcceptedRequest> open(PqRequest wire) async {
    final signature = parseSignature(wire.headers);
    final nonce = signature.nonce;
    if (nonce == null) {
      throw const PqException(
        PqFailure.malformedMessage,
        'The signature has no nonce parameter.',
      );
    }
    requireCoverage(signature, [
      component('@method'),
      component('@target-uri'),
      component('content-digest'),
    ]);
    requireTimeWindow(
      signature,
      now: secondsSinceEpoch(_clock),
      clockSkew: _clockSkew,
      maxValidity: _maxValidity,
    );
    final clientKey = _clientKeys[signature.keyId];
    if (clientKey == null) {
      throw const PqException(
        PqFailure.unknownKey,
        'The signature names a key that is not configured.',
      );
    }
    verifySignature(signature, clientKey, request: wire);
    verifyContentDigest(wire.headers['content-digest'], wire.body);

    final remembered = await _nonceStore.remember(
      signature.keyId,
      nonce,
      DateTime.fromMillisecondsSinceEpoch(
        (signature.expires + _clockSkew.inSeconds) * 1000,
        isUtc: true,
      ),
    );
    if (!remembered) {
      throw const PqException(
        PqFailure.replayed,
        'The nonce of the signature was used before, or the nonce store '
        'is full.',
      );
    }

    // From here on only what the signature covers is looked at.
    final headers = <String, String>{
      for (final name in signature.coveredFields)
        if (name != 'content-digest') name: wire.headers[name]!,
    };
    var body = wire.body;
    ResponseKeys? keys;

    final inField = headers.remove(encapsulationHeader);
    final inContent = headers['content-type'] == sealedRequestMediaType;
    if (inField != null || inContent) {
      final Uint8List encapsulated;
      if (inField == null) {
        encapsulated = body;
      } else {
        final item = parseSfItem(inField);
        final value = item?.value;
        if (inContent || body.isNotEmpty || value is! SfBytes) {
          throw const PqException(
            PqFailure.malformedMessage,
            'The $encapsulationHeader field is not a Byte Sequence, or it '
            'comes with content.',
          );
        }
        encapsulated = value.value;
      }
      final (status, content, responseKeys) = openRequest(
        encapsulatedRequest: encapsulated,
        decapsulationKeyFor: (id) => _decapsulationKeys[id],
        signerPublicKey: clientKey,
      );
      switch (status) {
        case OpenRequestStatus.malformed:
          throw const PqException(
            PqFailure.malformedMessage,
            'The sealed content is too short or names another HPKE '
            'ciphersuite.',
          );
        case OpenRequestStatus.unknownKey:
          throw const PqException(
            PqFailure.unknownKey,
            'The sealed content names a sealing key that is not configured.',
          );
        case OpenRequestStatus.failed:
          throw const PqException(
            PqFailure.openFailed,
            'The sealed content of the request does not open.',
          );
        case OpenRequestStatus.opened:
          body = content!.content;
          keys = responseKeys;
          if (content.mediaType.isEmpty) {
            headers.remove('content-type');
          } else {
            headers['content-type'] = content.mediaType;
          }
      }
    } else if (requireSealing) {
      throw const PqException(
        PqFailure.sealingRequired,
        'The content of the request is not sealed.',
      );
    }

    return PqAcceptedRequest._(
      this,
      PqRequest(wire.method, wire.uri, headers: headers, body: body),
      wire,
      signature.label,
      signature.keyId,
      keys,
    );
  }

  PqResponse _respond(PqAcceptedRequest accepted, PqResponse response) {
    if (response.statusCode < 200 || response.statusCode > 599) {
      throw ArgumentError.value(
        response.statusCode,
        'statusCode',
        'Must be from 200 to 599',
      );
    }
    checkOutgoingHeaders(response.headers);
    final headers = Map.of(response.headers);
    var body = response.body;
    final keys = accepted._keys;
    if (keys != null && body.isNotEmpty) {
      body = sealResponse(
        keys,
        SealedContent(headers['content-type'] ?? '', body),
      );
      headers['content-type'] = sealedResponseMediaType;
    }
    headers['content-digest'] = contentDigestOf(body);

    final created = secondsSinceEpoch(_clock);
    final parameters = SfInnerList(
      [
        component('@status'),
        for (final name in sortedNames(headers)) component(name),
        requestComponent('@method'),
        requestComponent('@target-uri'),
        requestComponent('content-digest'),
        requestSignatureInputComponent(accepted._label),
      ],
      {
        'created': SfInteger(created),
        'expires': SfInteger(created + _responseValidity.inSeconds),
        'keyid': SfString(_keyId),
        'alg': const SfString(signatureAlgorithm),
        'tag': const SfString(signatureTag),
      },
    );
    final (signatureInput, signature) = signMessage(
      parameters,
      _signingKey,
      request: accepted._wire,
      response: PqResponse(response.statusCode, headers: headers, body: body),
    );
    headers['signature-input'] = signatureInput;
    headers['signature'] = signature;
    return PqResponse(response.statusCode, headers: headers, body: body);
  }
}

/// A request that a [PqServer] verified and opened.
final class PqAcceptedRequest {
  PqAcceptedRequest._(
    this._server,
    this.request,
    this._wire,
    this._label,
    this.keyId,
    this._keys,
  );

  final PqServer _server;
  final PqRequest _wire;
  final String _label;
  final ResponseKeys? _keys;

  /// The verified request: the method, the address, the content, opened
  /// if it was sealed, and the header fields that the signature covers.
  ///
  /// Header fields that arrived without being signed are left out, so
  /// that nothing unverified is acted upon.
  final PqRequest request;

  /// The identifier of the client key that signed the request. It says
  /// who sent it.
  final String keyId;

  /// Whether the content of the request arrived sealed. The content of
  /// the response is then sealed too.
  bool get sealed => _keys != null;

  /// Signs [response] as the answer to this request, and seals its
  /// content if the request was [sealed].
  ///
  /// Returns the response to put on the wire. Send its status code,
  /// header fields and content unchanged.
  ///
  /// The signature covers the status code, every header field of
  /// [response], the digest of the content, and the method, the address,
  /// the digest and the signature parameters of the request. The response
  /// therefore verifies for this request only.
  ///
  /// Throws [ArgumentError] if the response cannot be protected: a status
  /// code outside 200 to 599, a header value outside printable ASCII, or
  /// one of the header fields this package writes itself.
  PqResponse respond(PqResponse response) => _server._respond(this, response);
}
