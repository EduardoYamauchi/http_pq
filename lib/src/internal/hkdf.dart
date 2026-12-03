import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';

import 'bytes.dart';

/// Output length of HMAC-SHA-384 and of HKDF-Extract with SHA-384, in bytes.
const int hashLength = Sha384.length;

/// HMAC with SHA-384 (RFC 2104, FIPS 198-1).
Uint8List hmacSha384(List<int> key, List<int> message) {
  const blockLength = Sha2.blockLength;
  // A key longer than a block is hashed first (RFC 2104, section 2).
  final blockKey = Uint8List(blockLength);
  if (key.length > blockLength) {
    blockKey.setRange(0, hashLength, Sha384.hash(key));
  } else {
    blockKey.setRange(0, key.length, key);
  }
  final innerPad = Uint8List(blockLength);
  final outerPad = Uint8List(blockLength);
  for (var i = 0; i < blockLength; i++) {
    innerPad[i] = blockKey[i] ^ 0x36;
    outerPad[i] = blockKey[i] ^ 0x5c;
  }
  final inner = Sha384()
    ..update(innerPad)
    ..update(message);
  final outer = Sha384()
    ..update(outerPad)
    ..update(inner.digest());
  return outer.digest();
}

/// HKDF-Extract with SHA-384 (RFC 5869, section 2.2).
///
/// An empty [salt] stands for a string of zeros, as the RFC defines. HMAC
/// pads a short key with zeros, so no special case is needed.
Uint8List hkdfExtract(List<int> salt, List<int> inputKeyMaterial) =>
    hmacSha384(salt, inputKeyMaterial);

/// HKDF-Expand with SHA-384 (RFC 5869, section 2.3).
///
/// Throws [ArgumentError] if [length] is negative or above 255 blocks of
/// output, the limit of the RFC.
Uint8List hkdfExpand(List<int> pseudoRandomKey, List<int> info, int length) {
  if (length < 0 || length > 255 * hashLength) {
    throw ArgumentError.value(length, 'length', 'Out of range for HKDF');
  }
  final out = Uint8List(length);
  var previous = Uint8List(0);
  var offset = 0;
  for (var counter = 1; offset < length; counter++) {
    previous = hmacSha384(
      pseudoRandomKey,
      concatBytes([
        previous,
        info,
        [counter],
      ]),
    );
    final take = length - offset < hashLength ? length - offset : hashLength;
    out.setRange(offset, offset + take, previous);
    offset += take;
  }
  return out;
}
