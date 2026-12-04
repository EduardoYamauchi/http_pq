import 'dart:math';
import 'dart:typed_data';

final Random _secureRandom = Random.secure();

/// Returns [length] bytes from the platform's cryptographic random
/// number generator.
Uint8List secureRandomBytes(int length) {
  final bytes = Uint8List(length);
  for (var i = 0; i < length; i++) {
    bytes[i] = _secureRandom.nextInt(256);
  }
  return bytes;
}

/// Concatenates [parts] into one new list.
Uint8List concatBytes(List<List<int>> parts) {
  var length = 0;
  for (final part in parts) {
    length += part.length;
  }
  final out = Uint8List(length);
  var offset = 0;
  for (final part in parts) {
    out.setRange(offset, offset + part.length, part);
    offset += part.length;
  }
  return out;
}

/// The bytes of [text], which must be ASCII.
Uint8List asciiBytes(String text) => Uint8List.fromList(text.codeUnits);

/// Whether every code unit of [text] is in the ASCII range.
bool isAscii(String text) {
  for (var i = 0; i < text.length; i++) {
    if (text.codeUnitAt(i) > 0x7f) return false;
  }
  return true;
}

/// Compares [a] and [b] without stopping at the first difference.
///
/// The running time depends on the lengths only, as far as the Dart runtime
/// allows.
bool constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var difference = 0;
  for (var i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i];
  }
  return difference == 0;
}

/// Encodes the non-negative [value] as [length] big-endian bytes
/// (I2OSP of RFC 8017, as used by RFC 9180).
///
/// Only the low 32 bits of [value] are used, so the same code is correct on
/// the web, where integers are doubles.
Uint8List i2osp(int value, int length) {
  final out = Uint8List(length);
  var rest = value;
  for (var i = length - 1; i >= 0 && rest != 0; i--) {
    out[i] = rest & 0xff;
    rest = rest >>> 8;
  }
  return out;
}
