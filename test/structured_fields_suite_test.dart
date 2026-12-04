// Runs the community test suite for Structured Fields
// (https://github.com/httpwg/structured-field-tests), which RFC 9651,
// Appendix B names, against the parser and the serializer.
//
// test/vectors/structured_field_tests.dart holds the JSON files of the
// suite. Its README defines the record format this harness reads.

import 'dart:convert';
import 'dart:typed_data';

import 'package:http_pq/src/internal/structured_fields.dart';
import 'package:test/test.dart';

import 'vectors/structured_field_tests.dart';

/// Whether the platform represents integers as doubles, as JavaScript
/// does.
const bool _integersAreDoubles = identical(0, 0.0);

const _base32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/// Base32 of RFC 4648, section 6, which the suite uses for byte sequences.
String _base32(List<int> bytes) {
  final out = StringBuffer();
  var buffer = 0;
  var bits = 0;
  for (final byte in bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.write(_base32Alphabet[(buffer >> bits) & 31]);
    }
    buffer &= (1 << bits) - 1;
  }
  if (bits > 0) out.write(_base32Alphabet[(buffer << (5 - bits)) & 31]);
  while (out.length % 8 != 0) {
    out.write('=');
  }
  return out.toString();
}

Uint8List _fromBase32(String text) {
  final out = <int>[];
  var buffer = 0;
  var bits = 0;
  for (final unit in text.replaceAll('=', '').codeUnits) {
    buffer = (buffer << 5) | _base32Alphabet.indexOf(String.fromCharCode(unit));
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.add((buffer >> bits) & 0xff);
    }
    buffer &= (1 << bits) - 1;
  }
  return Uint8List.fromList(out);
}

/// Whether [actual] is the bare item the suite describes as [expected].
///
/// JSON cannot tell 1 from 1.0 on every platform, so an Integer and a
/// Decimal both match a number of the same value. The comparison of the
/// canonical serialization, which every passing record also gets, tells
/// the two apart.
bool _bareMatches(SfBareItem actual, Object? expected) {
  if (expected is Map<String, Object?>) {
    final value = expected['value'];
    return switch (expected['__type']) {
      'token' => actual is SfToken && actual.value == value,
      'binary' => actual is SfBytes && _base32(actual.value) == value,
      'date' => actual is SfDate && actual.seconds == value,
      'displaystring' => actual is SfDisplayString && actual.value == value,
      _ => false,
    };
  }
  return switch (expected) {
    final bool value => actual is SfBoolean && actual.value == value,
    final String value => actual is SfString && actual.value == value,
    final num value => switch (actual) {
      SfInteger() => actual.value == value,
      SfDecimal() => (actual.thousandths - value * 1000).abs() < 1e-3,
      _ => false,
    },
    _ => false,
  };
}

bool _parametersMatch(Map<String, SfBareItem> actual, Object? expected) {
  final pairs = (expected! as List<Object?>).cast<List<Object?>>();
  if (pairs.length != actual.length) return false;
  final entries = actual.entries.toList();
  for (var i = 0; i < pairs.length; i++) {
    if (entries[i].key != pairs[i][0]) return false;
    if (!_bareMatches(entries[i].value, pairs[i][1])) return false;
  }
  return true;
}

bool _memberMatches(SfMember actual, Object? expected) {
  final pair = expected! as List<Object?>;
  if (!_parametersMatch(actual.parameters, pair[1])) return false;
  switch (actual) {
    case SfItem():
      return _bareMatches(actual.value, pair[0]);
    case SfInnerList():
      final items = pair[0];
      if (items is! List<Object?> || items.length != actual.items.length) {
        return false;
      }
      for (var i = 0; i < items.length; i++) {
        if (!_memberMatches(actual.items[i], items[i])) return false;
      }
      return true;
  }
}

bool _listMatches(List<SfMember> actual, Object? expected) {
  final members = expected! as List<Object?>;
  if (members.length != actual.length) return false;
  for (var i = 0; i < members.length; i++) {
    if (!_memberMatches(actual[i], members[i])) return false;
  }
  return true;
}

bool _dictionaryMatches(Map<String, SfMember> actual, Object? expected) {
  final pairs = (expected! as List<Object?>).cast<List<Object?>>();
  if (pairs.length != actual.length) return false;
  final entries = actual.entries.toList();
  for (var i = 0; i < pairs.length; i++) {
    if (entries[i].key != pairs[i][0]) return false;
    if (!_memberMatches(entries[i].value, pairs[i][1])) return false;
  }
  return true;
}

/// Rounds a decimal number, given as the shortest text that reads back as
/// the same double, to thousandths, with ties going to the even digit
/// (RFC 9651, section 4.1.5, step 2).
int _thousandths(num value) {
  var text = value.toString();
  final negative = text.startsWith('-');
  if (negative) text = text.substring(1);
  if (text.contains('e')) throw StateError('Unexpected notation: $text');
  final dot = text.indexOf('.');
  final whole = dot < 0 ? text : text.substring(0, dot);
  final fraction = dot < 0 ? '' : text.substring(dot + 1);
  var result =
      int.parse(whole) * 1000 +
      int.parse(fraction.padRight(3, '0').substring(0, 3));
  if (fraction.length > 3) {
    final rest = fraction.substring(3);
    final first = rest.codeUnitAt(0) - 0x30;
    final beyond = rest.substring(1).replaceAll('0', '').isNotEmpty;
    if (first > 5 || (first == 5 && (beyond || result.isOdd))) result++;
  }
  return negative ? -result : result;
}

SfBareItem _bareFromJson(Object? json) {
  if (json is Map<String, Object?>) {
    final value = json['value'];
    return switch (json['__type']) {
      'token' => SfToken(value! as String),
      'binary' => SfBytes(_fromBase32(value! as String)),
      'date' => SfDate(value! as int),
      'displaystring' => SfDisplayString(value! as String),
      final other => throw StateError('Unknown type $other'),
    };
  }
  return switch (json) {
    final bool value => SfBoolean(value),
    final String value => SfString(value),
    final int value => SfInteger(value),
    final num value => SfDecimal(_thousandths(value)),
    _ => throw StateError('Unexpected value $json'),
  };
}

Map<String, SfBareItem> _parametersFromJson(Object? json) => {
  for (final pair in (json! as List<Object?>).cast<List<Object?>>())
    pair[0]! as String: _bareFromJson(pair[1]),
};

SfMember _memberFromJson(Object? json) {
  final pair = json! as List<Object?>;
  final parameters = _parametersFromJson(pair[1]);
  final value = pair[0];
  if (value is List<Object?>) {
    return SfInnerList([
      for (final item in value) _memberFromJson(item) as SfItem,
    ], parameters);
  }
  return SfItem(_bareFromJson(value), parameters);
}

String _serializeFromJson(String type, Object? expected) => switch (type) {
  'item' => serializeSfMember(_memberFromJson(expected)),
  'list' => serializeSfList([
    for (final member in expected! as List<Object?>) _memberFromJson(member),
  ]),
  _ => serializeSfDictionary({
    for (final pair in (expected! as List<Object?>).cast<List<Object?>>())
      pair[0]! as String: _memberFromJson(pair[1]),
  }),
};

void main() {
  var parsed = 0;
  var rejected = 0;

  group('parsing tests', () {
    for (final MapEntry(key: file, value: json)
        in structuredFieldParsingTests.entries) {
      test(file, () {
        for (final record
            in (jsonDecode(json) as List<Object?>)
                .cast<Map<String, Object?>>()) {
          final name = '$file: ${record['name']}';
          final raw = (record['raw']! as List<Object?>).cast<String>();
          final type = record['header_type']! as String;
          final mustFail = record['must_fail'] == true;
          final canFail = record['can_fail'] == true;
          final input = raw.join(', ');

          final Object? value = switch (type) {
            'item' => parseSfItem(input),
            'list' => parseSfList(input),
            _ => parseSfDictionary(input),
          };
          if (mustFail) {
            expect(value, isNull, reason: name);
            rejected++;
            continue;
          }
          if (value == null && canFail) {
            rejected++;
            continue;
          }
          expect(value, isNotNull, reason: name);
          parsed++;

          final expected = record['expected'];
          final String serialized;
          switch (value) {
            case final SfItem item:
              expect(_memberMatches(item, expected), isTrue, reason: name);
              serialized = serializeSfMember(item);
            case final List<SfMember> list:
              expect(_listMatches(list, expected), isTrue, reason: name);
              serialized = serializeSfList(list);
            case final Map<String, SfMember> dictionary:
              expect(
                _dictionaryMatches(dictionary, expected),
                isTrue,
                reason: name,
              );
              serialized = serializeSfDictionary(dictionary);
            default:
              fail('Unexpected value for $name');
          }

          // The canonical form is given when it differs from the input.
          // An empty array means that the field is omitted.
          final canonical = record['canonical'] as List<Object?>?;
          final expectedText = canonical == null
              ? input
              : (canonical.isEmpty ? '' : canonical.single! as String);
          expect(serialized, expectedText, reason: name);

          // The value the suite expects serializes to the canonical form.
          // Where integers are doubles, JSON does not say whether 1.0 is
          // an Integer or a Decimal, so this check needs real integers.
          if (!_integersAreDoubles) {
            expect(
              _serializeFromJson(type, expected),
              expectedText,
              reason: name,
            );
          }
        }
      });
    }

    test('the suite has 1607 parsing records', () {
      expect(parsed + rejected, 1607);
      expect(parsed, greaterThan(500));
      expect(rejected, greaterThan(500));
    });
  });

  group('serialisation tests', () {
    var count = 0;
    for (final MapEntry(key: file, value: json)
        in structuredFieldSerialisationTests.entries) {
      test(file, () {
        for (final record
            in (jsonDecode(json) as List<Object?>)
                .cast<Map<String, Object?>>()) {
          final name = '$file: ${record['name']}';
          final type = record['header_type']! as String;
          count++;
          if (record['must_fail'] == true) {
            expect(
              () => _serializeFromJson(type, record['expected']),
              throwsA(isA<SfSerializationError>()),
              reason: name,
            );
          } else {
            expect(
              _serializeFromJson(type, record['expected']),
              (record['canonical']! as List<Object?>).single,
              reason: name,
            );
          }
        }
      });
    }

    test('the suite has 555 serialisation records', () {
      expect(count, 555);
    });
  });
}
