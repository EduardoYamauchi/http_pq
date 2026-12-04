// Cases of the Structured Fields code that the community suite does not
// reach. The suite itself runs in structured_fields_suite_test.dart.

import 'package:http_pq/src/internal/structured_fields.dart';
import 'package:test/test.dart';

void main() {
  test('zero has no sign, also where integers are doubles', () {
    expect(serializeSfMember(parseSfItem('-0')!), '0');
    expect(serializeSfMember(parseSfItem('@-0')!), '@0');
    expect(serializeSfMember(parseSfItem('-0.0')!), '0.0');
    expect(serializeSfMember(parseSfItem('-0.000')!), '0.0');
    expect(serializeSfBareItem(const SfInteger(-0)), '0');
    expect(serializeSfBareItem(const SfDecimal(-0)), '0.0');
    expect(serializeSfBareItem(const SfDate(-0)), '@0');
    expect(serializeSfMember(parseSfItem('-1')!), '-1');
    expect(serializeSfMember(parseSfItem('-0.5')!), '-0.5');
  });

  test('a Display String with a lone surrogate cannot be serialized', () {
    for (final value in [
      '\ud83d', // a high surrogate at the end
      '\ud83dx', // a high surrogate before another character
      '\ude00', // a low surrogate alone
      'a\ude00b',
    ]) {
      expect(
        () => serializeSfBareItem(SfDisplayString(value)),
        throwsA(isA<SfSerializationError>()),
      );
    }
    // A pair is fine.
    expect(
      serializeSfBareItem(const SfDisplayString('\ud83d\ude00')),
      '%"%f0%9f%98%80"',
    );
  });

  test('a serialization error says what is wrong', () {
    Object? caught;
    try {
      serializeSfBareItem(const SfInteger(1000000000000000));
    } on SfSerializationError catch (error) {
      caught = error;
    }
    expect('$caught', 'SfSerializationError: Integer out of range');
    expect(
      () => serializeSfBareItem(const SfDecimal(1000000000000000)),
      throwsA(
        isA<SfSerializationError>().having(
          (e) => e.message,
          'message',
          'Decimal out of range',
        ),
      ),
    );
  });

  test('the parsers return null for input that is not a field value', () {
    expect(parseSfItem(''), isNull);
    expect(parseSfItem('a, b'), isNull);
    expect(parseSfList('a,,b'), isNull);
    expect(parseSfDictionary('a=1, =2'), isNull);
    expect(parseSfList(''), isEmpty);
    expect(parseSfDictionary(''), isEmpty);
  });
}
