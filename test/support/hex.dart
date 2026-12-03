import 'dart:typed_data';

const String _digits = '0123456789abcdef';

/// Decodes a lowercase or uppercase hexadecimal string.
Uint8List hexDecode(String hex) {
  if (hex.length.isOdd) {
    throw FormatException('Hex string has odd length', hex);
  }
  final bytes = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < bytes.length; i++) {
    bytes[i] = int.parse(hex.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return bytes;
}

/// Encodes [bytes] as lowercase hexadecimal.
String hexEncode(List<int> bytes) {
  final buffer = StringBuffer();
  for (final byte in bytes) {
    buffer
      ..write(_digits[byte >> 4])
      ..write(_digits[byte & 0xf]);
  }
  return buffer.toString();
}

/// Deterministic filler bytes.
///
/// Matches `pattern()` in `tool/generate_reference_vectors.py`.
Uint8List pattern(int length, int seed) {
  final bytes = Uint8List(length);
  for (var i = 0; i < length; i++) {
    bytes[i] = (i * 131 + seed) & 0xff;
  }
  return bytes;
}
