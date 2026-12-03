// Sealing of request and response content with HPKE.
//
// The byte layouts and the key derivation are those of Oblivious HTTP
// (RFC 9458, sections 4.1 to 4.4), reused the way section 4.6 of that RFC
// describes: with media types and constant strings of their own. What is
// sealed is the content of an ordinary HTTP message and its media type,
// not a binary HTTP message.
//
// doc/PROTOCOL.md describes the format and lists the differences.

import 'dart:typed_data';

import 'bytes.dart';
import 'hkdf.dart';
import 'hpke.dart';

/// Media type of a sealed request. Not registered: the "x." tree of
/// RFC 6838, section 3.4.
const String sealedRequestMediaType = 'application/x.http-pq-req';

/// Media type of a sealed response. Not registered: the "x." tree of
/// RFC 6838, section 3.4.
const String sealedResponseMediaType = 'application/x.http-pq-res';

/// Field that carries the Encapsulated Request of a request without
/// content, as a Byte Sequence. Not registered.
const String encapsulationHeader = 'http-pq-encapsulation';

/// Constant string of the HPKE `info` (RFC 9458, section 4.3, step 2).
const String _requestLabel = 'http_pq/0.1 request';

/// Constant string of the HPKE exporter context (RFC 9458, section 4.4,
/// step 1).
const String _responseLabel = 'http_pq/0.1 response';

/// Length of the header of an Encapsulated Request: the key identifier and
/// the three HPKE identifiers.
const int _headerLength = 7;

/// `max(Nn, Nk)`: the length of the exported secret and of the response
/// nonce (RFC 9458, section 4.4).
const int _responseNonceLength = hpkeKeyLength;

/// Shortest Encapsulated Request: its header, the encapsulated key and
/// the tag of an empty ciphertext.
const int minEncapsulatedRequestLength =
    _headerLength + hpkeEncLength + hpkeTagLength;

final Uint8List _noBytes = Uint8List(0);

/// Whether [mediaType] can be stored in sealed content: at most 65535
/// characters of visible ASCII, spaces and tabs.
bool isSealableMediaType(String mediaType) {
  if (mediaType.length > 0xffff) return false;
  for (var i = 0; i < mediaType.length; i++) {
    final c = mediaType.codeUnitAt(i);
    if (c != 0x09 && (c < 0x20 || c > 0x7e)) return false;
  }
  return true;
}

/// Writes the plaintext that gets sealed: the length of the media type as
/// two bytes, the media type and the content.
Uint8List _encodeContent(String mediaType, Uint8List content) {
  if (!isSealableMediaType(mediaType)) {
    throw ArgumentError.value(
      mediaType,
      'mediaType',
      'Must be at most 65535 characters of printable ASCII',
    );
  }
  return concatBytes([
    i2osp(mediaType.length, 2),
    asciiBytes(mediaType),
    content,
  ]);
}

/// Reads the plaintext written by [_encodeContent], or returns `null` if
/// it is malformed.
SealedContent? _decodeContent(Uint8List plaintext) {
  if (plaintext.length < 2) return null;
  final length = (plaintext[0] << 8) | plaintext[1];
  if (plaintext.length < 2 + length) return null;
  final mediaType = String.fromCharCodes(plaintext, 2, 2 + length);
  if (!isSealableMediaType(mediaType)) return null;
  return SealedContent(mediaType, plaintext.sublist(2 + length));
}

/// Content and its media type, as they are inside a sealed message.
final class SealedContent {
  /// Creates the pair.
  const SealedContent(this.mediaType, this.content);

  /// The media type of [content]. Empty if the message had none.
  final String mediaType;

  /// The content of the message.
  final Uint8List content;
}

/// What both sides keep of a sealed request in order to seal and open its
/// response (RFC 9458, section 4.4).
final class ResponseKeys {
  ResponseKeys._(this._enc, HpkeContext context)
    : _secret = context.export(
        asciiBytes(_responseLabel),
        _responseNonceLength,
      );

  final Uint8List _enc;
  final Uint8List _secret;

  /// RFC 9458, section 4.4, steps 3 to 5.
  (Uint8List key, Uint8List nonce) _derive(Uint8List responseNonce) {
    final prk = hkdfExtract(concatBytes([_enc, responseNonce]), _secret);
    return (
      hkdfExpand(prk, asciiBytes('key'), hpkeKeyLength),
      hkdfExpand(prk, asciiBytes('nonce'), hpkeNonceLength),
    );
  }
}

/// The HPKE `info`: the constant string, a zero byte and the header, as
/// in RFC 9458, section 4.3, followed by the ML-DSA-87 public key of the
/// signer of the request.
///
/// The public key is an addition of this wire format. RFC 9180,
/// section 5.1.3 advises to put the identity of the sender into `info`.
/// It ties the sealed content, and the keys of the response, to the party
/// that signed the request.
Uint8List _info(Uint8List header, Uint8List signerPublicKey) => concatBytes([
  asciiBytes(_requestLabel),
  [0],
  header,
  signerPublicKey,
]);

/// Seals [content] for the holder of the ML-KEM-1024 key
/// [recipientPublicKey] (RFC 9458, section 4.3).
///
/// Returns the Encapsulated Request and the keys for the response.
///
/// Throws [ArgumentError] if [keyId] is not a byte, or if the media type
/// cannot be stored. Throws the `InvalidKeyException` of package cnsa if
/// the recipient key is not valid.
(Uint8List encapsulatedRequest, ResponseKeys keys) sealRequest({
  required int keyId,
  required Uint8List recipientPublicKey,
  required Uint8List signerPublicKey,
  required SealedContent content,
}) {
  if (keyId < 0 || keyId > 255) {
    throw ArgumentError.value(keyId, 'keyId', 'Must be from 0 to 255');
  }
  final plaintext = _encodeContent(content.mediaType, content.content);
  final header = concatBytes([
    [keyId],
    i2osp(hpkeKemId, 2),
    i2osp(hpkeKdfId, 2),
    i2osp(hpkeAeadId, 2),
  ]);
  final (enc, context) = hpkeSetupBaseSender(
    recipientPublicKey,
    _info(header, signerPublicKey),
  );
  final ciphertext = context.seal(_noBytes, plaintext);
  return (concatBytes([header, enc, ciphertext]), ResponseKeys._(enc, context));
}

/// The outcome of [openRequest].
enum OpenRequestStatus {
  /// The content was opened.
  opened,

  /// The message is too short or names another HPKE ciphersuite.
  malformed,

  /// The key identifier is not known.
  unknownKey,

  /// The content does not decrypt, or the plaintext is malformed.
  failed,
}

/// Opens an Encapsulated Request (RFC 9458, section 4.3).
///
/// [decapsulationKeyFor] returns the expanded ML-KEM-1024 decapsulation
/// key for a key identifier, or `null` if there is none.
///
/// Returns the status and, when it is [OpenRequestStatus.opened], the
/// content and the keys for the response. Never throws for any input
/// bytes.
(OpenRequestStatus status, SealedContent? content, ResponseKeys? keys)
openRequest({
  required Uint8List encapsulatedRequest,
  required Uint8List? Function(int keyId) decapsulationKeyFor,
  required Uint8List signerPublicKey,
}) {
  final message = encapsulatedRequest;
  if (message.length < minEncapsulatedRequestLength) {
    return (OpenRequestStatus.malformed, null, null);
  }
  final header = Uint8List.sublistView(message, 0, _headerLength);
  final kemId = (header[1] << 8) | header[2];
  final kdfId = (header[3] << 8) | header[4];
  final aeadId = (header[5] << 8) | header[6];
  if (kemId != hpkeKemId || kdfId != hpkeKdfId || aeadId != hpkeAeadId) {
    return (OpenRequestStatus.malformed, null, null);
  }
  final decapsulationKey = decapsulationKeyFor(header[0]);
  if (decapsulationKey == null) {
    return (OpenRequestStatus.unknownKey, null, null);
  }
  final enc = message.sublist(_headerLength, _headerLength + hpkeEncLength);
  final context = hpkeSetupBaseRecipient(
    enc,
    decapsulationKey,
    _info(header, signerPublicKey),
  );
  final plaintext = context.open(
    _noBytes,
    Uint8List.sublistView(message, _headerLength + hpkeEncLength),
  );
  final content = plaintext == null ? null : _decodeContent(plaintext);
  if (content == null) return (OpenRequestStatus.failed, null, null);
  return (OpenRequestStatus.opened, content, ResponseKeys._(enc, context));
}

/// Seals the content of a response with the keys of its request
/// (RFC 9458, section 4.4). Returns the Encapsulated Response.
Uint8List sealResponse(ResponseKeys keys, SealedContent content) {
  final plaintext = _encodeContent(content.mediaType, content.content);
  final responseNonce = secureRandomBytes(_responseNonceLength);
  final (key, nonce) = keys._derive(responseNonce);
  // The fresh response nonce makes the key and the nonce of this message
  // unique, so they are used once.
  final ciphertext = aeadSeal(key, nonce, plaintext);
  return concatBytes([responseNonce, ciphertext]);
}

/// Opens an Encapsulated Response (RFC 9458, section 4.4).
///
/// Returns `null` if the message is too short, does not decrypt or holds a
/// malformed plaintext. Never throws for any input bytes.
SealedContent? openResponse(ResponseKeys keys, Uint8List encapsulated) {
  if (encapsulated.length < _responseNonceLength + hpkeTagLength) return null;
  final (key, nonce) = keys._derive(
    Uint8List.sublistView(encapsulated, 0, _responseNonceLength),
  );
  final plaintext = aeadOpen(
    key,
    nonce,
    Uint8List.sublistView(encapsulated, _responseNonceLength),
  );
  return plaintext == null ? null : _decodeContent(plaintext);
}
