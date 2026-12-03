// HMAC-SHA-384 and HKDF-SHA-384, checked against RFC 4231 and Project
// Wycheproof. RFC 5869 has no SHA-384 test case, so the HKDF vectors are
// the Wycheproof ones.

import 'dart:convert';
import 'dart:typed_data';

import 'package:http_pq/src/internal/hkdf.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'vectors/hkdf_sha384_wycheproof.dart';
import 'vectors/hmac_sha384_wycheproof.dart';

/// RFC 4231, section 4: key, data, HMAC-SHA-384.
const _rfc4231 = [
  (
    '0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b',
    '4869205468657265',
    'afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c'
        'faea9ea9076ede7f4af152e8b2fa9cb6',
  ),
  (
    '4a656665',
    '7768617420646f2079612077616e7420666f72206e6f7468696e673f',
    'af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e'
        '8e2240ca5e69e2c78b3239ecfab21649',
  ),
  (
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd'
        'dddddddddddddddddddddddddddddddddddd',
    '88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b'
        '2a5ab39dc13814b94e3ab6e101a34f27',
  ),
  (
    '0102030405060708090a0b0c0d0e0f10111213141516171819',
    'cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd'
        'cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd',
    '3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e'
        '6801dd23c4a7d679ccf8a386c674cffb',
  ),
  // Test case 5 truncates the output to 128 bits.
  (
    '0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c',
    '546573742057697468205472756e636174696f6e',
    '3abf34c3503b2a23a46efc619baef897',
  ),
  // Test cases 6 and 7 use a key of 131 bytes of 0xaa, longer than a block.
  (
    '',
    '54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a'
        '65204b6579202d2048617368204b6579204669727374',
    '4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c6'
        '0c2ef6ab4030fe8296248df163f44952',
  ),
  (
    '',
    '5468697320697320612074657374207573696e672061206c6172676572207468'
        '616e20626c6f636b2d73697a65206b657920616e642061206c61726765722074'
        '68616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565'
        '647320746f20626520686173686564206265666f7265206265696e6720757365'
        '642062792074686520484d414320616c676f726974686d2e',
    '6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5'
        'a678cc31e799176d3860e6110c46523e',
  ),
];

Iterable<Map<String, Object?>> _tests(String json) sync* {
  final document = jsonDecode(json) as Map<String, Object?>;
  for (final group
      in (document['testGroups']! as List<Object?>)
          .cast<Map<String, Object?>>()) {
    for (final test
        in (group['tests']! as List<Object?>).cast<Map<String, Object?>>()) {
      yield {...test, 'tagSize': group['tagSize']};
    }
  }
}

void main() {
  group('HMAC-SHA-384', () {
    test('RFC 4231 test cases 1 to 7', () {
      for (final (index, (key, data, expected)) in _rfc4231.indexed) {
        final keyBytes = key.isEmpty
            ? Uint8List.fromList(List.filled(131, 0xaa))
            : hexDecode(key);
        final mac = hexEncode(hmacSha384(keyBytes, hexDecode(data)));
        expect(
          mac.substring(0, expected.length),
          expected,
          reason: 'test case ${index + 1}',
        );
      }
    });

    test('Project Wycheproof, 174 cases', () {
      var valid = 0;
      var invalid = 0;
      for (final test in _tests(wycheproofHmacSha384Json)) {
        final tagLength = (test['tagSize']! as int) ~/ 8;
        final mac = hmacSha384(
          hexDecode(test['key']! as String),
          hexDecode(test['msg']! as String),
        );
        final matches =
            hexEncode(mac.sublist(0, tagLength)) == test['tag']! as String;
        if (test['result'] == 'valid') {
          expect(matches, isTrue, reason: 'tcId ${test['tcId']}');
          valid++;
        } else {
          expect(matches, isFalse, reason: 'tcId ${test['tcId']}');
          invalid++;
        }
      }
      expect(valid + invalid, 174);
      expect(invalid, greaterThan(0));
    });
  });

  group('HKDF-SHA-384', () {
    test('Project Wycheproof, 83 cases', () {
      var valid = 0;
      var invalid = 0;
      for (final test in _tests(wycheproofHkdfSha384Json)) {
        final size = test['size']! as int;
        final prk = hkdfExtract(
          hexDecode(test['salt']! as String),
          hexDecode(test['ikm']! as String),
        );
        final info = hexDecode(test['info']! as String);
        if (test['result'] == 'valid') {
          expect(
            hexEncode(hkdfExpand(prk, info, size)),
            test['okm'],
            reason: 'tcId ${test['tcId']}',
          );
          valid++;
        } else {
          // The invalid cases ask for more output than HKDF allows.
          expect(size, greaterThan(255 * hashLength));
          expect(() => hkdfExpand(prk, info, size), throwsArgumentError);
          invalid++;
        }
      }
      expect(valid + invalid, 83);
      expect(invalid, greaterThan(0));
    });

    test('rejects a negative length and allows the longest output', () {
      final prk = hkdfExtract(const [], const [1, 2, 3]);
      expect(() => hkdfExpand(prk, const [], -1), throwsArgumentError);
      expect(hkdfExpand(prk, const [], 0), isEmpty);
      expect(hkdfExpand(prk, const [], 255 * hashLength), hasLength(12240));
    });
  });
}
