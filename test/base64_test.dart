import 'dart:convert' as convert;
import 'dart:typed_data';

import 'package:http_pq/src/internal/base64.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

void main() {
  test('encodes the test vectors of RFC 4648, section 10', () {
    const vectors = {
      '': '',
      'f': 'Zg==',
      'fo': 'Zm8=',
      'foo': 'Zm9v',
      'foob': 'Zm9vYg==',
      'fooba': 'Zm9vYmE=',
      'foobar': 'Zm9vYmFy',
    };
    for (final MapEntry(key: text, value: encoded) in vectors.entries) {
      expect(base64Encode(convert.ascii.encode(text)), encoded);
      expect(base64DecodeLenient(encoded), convert.ascii.encode(text));
    }
  });

  test('agrees with dart:convert for every length up to 64', () {
    for (var length = 0; length <= 64; length++) {
      final bytes = pattern(length, 7 * length + 3);
      final encoded = base64Encode(bytes);
      expect(encoded, convert.base64.encode(bytes));
      expect(base64DecodeLenient(encoded), bytes);
    }
  });

  test('the URL-safe form has no padding and no "+" or "/"', () {
    final bytes = Uint8List.fromList([0xfb, 0xff, 0xfe, 0x01]);
    expect(base64Encode(bytes), '+//+AQ==');
    expect(base64UrlEncode(bytes), '-__-AQ');
  });

  test('accepts missing padding and non-zero pad bits', () {
    expect(base64DecodeLenient('aGVsbG8'), convert.ascii.encode('hello'));
    expect(base64DecodeLenient('iZ=='), [0x89]);
    expect(base64DecodeLenient('iZ'), [0x89]);
    expect(base64DecodeLenient('aGVsbG8=='), convert.ascii.encode('hello'));
  });

  test('rejects what no byte sequence encodes', () {
    for (final text in [
      'a',
      'aaaaa',
      '=aGVsbG8=',
      'a=GVsbG8=',
      'aGVsbG8===',
      'aGVs bG8=',
      'aGVsbG8.',
      '_-Ah',
      'aGVsbG!8',
      '\u00e9A==',
      'A\nA==',
    ]) {
      expect(base64DecodeLenient(text), isNull, reason: text);
    }
  });
}
