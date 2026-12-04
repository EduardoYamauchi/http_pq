// Base64 for data that travels in the clear: signatures, digests, sealed
// content and nonces.
//
// The encoder indexes a table and the decoder branches on the characters,
// so the running time depends on the data. Do not use this file for a key
// or a shared secret. `test/secret_handling_test.dart` fails if a file
// that handles secrets imports it.

import 'dart:typed_data';

const String _alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/// Encodes [bytes] in the Base64 alphabet of RFC 4648, section 4, with
/// padding.
String base64Encode(List<int> bytes) {
  final out = StringBuffer();
  var i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    final b0 = bytes[i], b1 = bytes[i + 1], b2 = bytes[i + 2];
    out
      ..write(_alphabet[b0 >> 2])
      ..write(_alphabet[((b0 & 0x03) << 4) | (b1 >> 4)])
      ..write(_alphabet[((b1 & 0x0f) << 2) | (b2 >> 6)])
      ..write(_alphabet[b2 & 0x3f]);
  }
  final rest = bytes.length - i;
  if (rest == 1) {
    final b0 = bytes[i];
    out
      ..write(_alphabet[b0 >> 2])
      ..write(_alphabet[(b0 & 0x03) << 4])
      ..write('==');
  } else if (rest == 2) {
    final b0 = bytes[i], b1 = bytes[i + 1];
    out
      ..write(_alphabet[b0 >> 2])
      ..write(_alphabet[((b0 & 0x03) << 4) | (b1 >> 4)])
      ..write(_alphabet[(b1 & 0x0f) << 2])
      ..write('=');
  }
  return out.toString();
}

/// Encodes [bytes] in the URL-safe alphabet of RFC 4648, section 5,
/// without padding.
String base64UrlEncode(List<int> bytes) => base64Encode(
  bytes,
).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');

int _valueOf(int unit) {
  if (unit >= 0x41 && unit <= 0x5a) return unit - 0x41;
  if (unit >= 0x61 && unit <= 0x7a) return unit - 0x61 + 26;
  if (unit >= 0x30 && unit <= 0x39) return unit - 0x30 + 52;
  if (unit == 0x2b) return 62;
  if (unit == 0x2f) return 63;
  return -1;
}

/// Decodes Base64 text as RFC 9651, section 4.2.7 asks of a parser.
///
/// Characters outside the alphabet of RFC 4648, section 4 are rejected.
/// Missing or partial padding and non-zero pad bits are accepted, as the
/// RFC recommends. Padding in the middle of the text, more than two padding
/// characters and a length that no byte sequence encodes are rejected.
///
/// Returns `null` if [text] is not valid. Never throws.
Uint8List? base64DecodeLenient(String text) {
  var end = text.length;
  var padding = 0;
  while (end > 0 && text.codeUnitAt(end - 1) == 0x3d) {
    end--;
    padding++;
  }
  if (padding > 2) return null;
  final remainder = end % 4;
  if (remainder == 1) return null;

  final out = Uint8List((end ~/ 4) * 3 + (remainder == 0 ? 0 : remainder - 1));
  var o = 0;
  var buffer = 0;
  var bits = 0;
  for (var i = 0; i < end; i++) {
    final value = _valueOf(text.codeUnitAt(i));
    if (value < 0) return null;
    buffer = ((buffer << 6) | value) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (buffer >> bits) & 0xff;
    }
  }
  return out;
}
