import 'dart:typed_data';

import 'package:test/test.dart';

import 'hex.dart';

/// Multiplies the number of rounds of every fuzz test.
///
/// The default keeps the suite fast. A longer run is one flag away:
///
/// ```sh
/// dart -Dhttp_pq.fuzzScale=50 test/fuzz/parser_fuzz_test.dart
/// ```
const int fuzzScale = int.fromEnvironment('http_pq.fuzzScale', defaultValue: 1);

/// A small deterministic random number generator (xorshift32).
///
/// `Random(seed)` of `dart:math` does not promise the same sequence on every
/// platform and SDK release. This one does, so a failing round can be
/// reproduced anywhere from the seed and the round number.
final class FuzzRandom {
  /// Creates a generator from a non-zero 32-bit [seed].
  FuzzRandom(int seed) : _state = seed & 0xffffffff {
    if (_state == 0) throw ArgumentError.value(seed, 'seed', 'Must not be 0');
  }

  int _state;

  /// The next 32-bit value.
  int nextUint32() {
    var x = _state;
    x ^= (x << 13) & 0xffffffff;
    x ^= x >>> 17;
    x ^= (x << 5) & 0xffffffff;
    return _state = x;
  }

  /// A value from 0 up to, but not including, [bound].
  int below(int bound) => nextUint32() % bound;

  /// Whether a coin with one chance in [sides] came up.
  bool oneIn(int sides) => below(sides) == 0;

  /// [length] random bytes.
  Uint8List bytes(int length) {
    final bytes = Uint8List(length);
    for (var i = 0; i < length; i++) {
      bytes[i] = nextUint32() >>> 24;
    }
    return bytes;
  }
}

/// Byte values that sit on the boundaries decoders care about: the extremes
/// of a byte and the first bytes of the binary formats of this package.
const List<int> _interestingBytes = [
  0x00, 0x01, 0x02, 0x7f, 0x80, 0x81, 0xfe, 0xff, 0x42, 0x10, 0x20, 0x30, //
];

/// Code units that sit on the boundaries of a text parser: the delimiters
/// of Structured Fields, whitespace of several kinds, the Base64 alphabet
/// and its neighbours, and units outside ASCII, including a lone surrogate.
const List<int> _interestingUnits = [
  0x22, 0x5c, 0x28, 0x29, 0x3b, 0x3d, 0x2c, 0x3a, 0x3f, 0x40, 0x25, 0x2a, //
  0x2d, 0x2e, 0x0a, 0x0d, 0x20, 0x09, 0x00, 0x2b, 0x2f, 0x41, 0x5a, 0x61, //
  0x7a, 0x30, 0x39, 0x5b, 0x60, 0x7b, 0x5f, 0x7f, 0x80, 0xa0, 0xe9, 0x2028, //
  0xd800, 0xffff,
];

/// Returns a damaged copy of [valid] that always differs from it.
///
/// One to three edits are stacked: a bit flip, a replaced byte, a cut, an
/// extension, a removed or inserted range, an overwritten range or a
/// repeated range. One input in 24 is pure noise instead.
///
/// When [focusLength] is positive, half of the edits land in the
/// [focusLength] bytes that start at [focusStart]. That is how a test aims
/// at a header or a trailer of a long input.
Uint8List mutateBytes(
  FuzzRandom random,
  Uint8List valid, {
  int focusStart = 0,
  int focusLength = 0,
}) {
  if (random.oneIn(24)) return random.bytes(random.below(160));
  final mutated = _mutate(
    random,
    valid,
    focusStart,
    focusLength,
    () => random.oneIn(2)
        ? _interestingBytes[random.below(_interestingBytes.length)]
        : random.below(256),
  );
  return Uint8List.fromList(mutated);
}

/// Returns a damaged copy of [valid] that always differs from it.
///
/// The edits are those of [mutateBytes], applied to UTF-16 code units. Half
/// of them land in the first or the last 40 units, where a field value has
/// its member names and its parameters.
String mutateText(FuzzRandom random, String valid) {
  final units = valid.codeUnits;
  final atEnd = random.oneIn(2) && units.length > 40;
  final mutated = _mutate(
    random,
    units,
    atEnd ? units.length - 40 : 0,
    40,
    () => random.oneIn(4)
        ? 0x20 + random.below(0x5f)
        : _interestingUnits[random.below(_interestingUnits.length)],
  );
  return String.fromCharCodes(mutated);
}

List<int> _mutate(
  FuzzRandom random,
  List<int> valid,
  int focusStart,
  int focusLength,
  int Function() value,
) {
  final units = List<int>.of(valid);

  int position() {
    if (units.isEmpty) return 0;
    if (focusLength > 0 && focusStart < units.length && random.oneIn(2)) {
      final available = units.length - focusStart;
      return focusStart +
          random.below(focusLength < available ? focusLength : available);
    }
    return random.below(units.length);
  }

  final edits = 1 + random.below(3);
  for (var edit = 0; edit < edits; edit++) {
    final at = position();
    final span = 1 + random.below(8);
    switch (random.below(9)) {
      case 0 when units.isNotEmpty:
        units[at] ^= 1 << random.below(8);
      case 1 when units.isNotEmpty:
        units[at] = value();
      case 2:
        units.removeRange(at, units.length);
      case 3:
        units.addAll([for (var i = 0; i < span; i++) value()]);
      case 4 when units.isNotEmpty:
        units.removeRange(
          at,
          at + span < units.length ? at + span : units.length,
        );
      case 5:
        units.insertAll(at, [for (var i = 0; i < span; i++) value()]);
      case 6 when units.isNotEmpty:
        for (var i = at; i < at + span && i < units.length; i++) {
          units[i] = value();
        }
      case 7 when units.isNotEmpty:
        final end = at + span < units.length ? at + span : units.length;
        units.insertAll(at, units.sublist(at, end));
      default:
        units.add(value());
    }
  }

  // An edit can undo another one. The result must still be a damaged input.
  if (_sameUnits(units, valid)) {
    if (units.isEmpty) {
      units.add(value());
    } else {
      units[position()] ^= 1;
    }
  }
  return units;
}

bool _sameUnits(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// What a decoder did with one fuzzed input.
enum FuzzReaction {
  /// It returned a value.
  accepted,

  /// It threw the exception its documentation names.
  rejected,
}

/// Counts the reactions of one fuzz test.
final class FuzzTally {
  /// Number of inputs the decoder accepted.
  int accepted = 0;

  /// Number of inputs the decoder rejected with its documented exception.
  int rejected = 0;

  /// Runs [decode] on [input] and records the reaction.
  ///
  /// Returns the decoded value, or `null` if the decoder threw an error for
  /// which [isDocumented] holds. Any other error fails the test and prints
  /// the input, so the round can be replayed.
  T? run<T extends Object>(
    Object input,
    T Function() decode,
    bool Function(Object error) isDocumented,
  ) {
    final T value;
    try {
      value = decode();
    } catch (error, stackTrace) {
      if (isDocumented(error)) {
        rejected++;
        return null;
      }
      fail(
        'Undocumented reaction ${error.runtimeType}: $error\n'
        'Input: ${describeFuzzInput(input)}\n$stackTrace',
      );
    }
    accepted++;
    return value;
  }
}

/// Prints a fuzzed input as hexadecimal: bytes as they are, text as its
/// UTF-16 code units.
String describeFuzzInput(Object input) => switch (input) {
  final Uint8List bytes => 'bytes ${hexEncode(bytes)}',
  final String text =>
    'code units ${text.codeUnits.map((u) => u.toRadixString(16)).join(' ')}',
  _ => '$input',
};

/// Declares a test that calls [round] `rounds * fuzzScale` times with a
/// generator seeded with [seed], then hands the tally to [check].
void fuzzTest(
  String name, {
  required int seed,
  required int rounds,
  required void Function(FuzzRandom random, FuzzTally tally) round,
  void Function(FuzzTally tally)? check,
}) {
  test(name, timeout: const Timeout(Duration(minutes: 2 * fuzzScale)), () {
    final random = FuzzRandom(seed);
    final tally = FuzzTally();
    final total = rounds * fuzzScale;
    for (var i = 0; i < total; i++) {
      try {
        round(random, tally);
      } on TestFailure catch (failure) {
        fail('Round $i of $total, seed $seed.\n${failure.message}');
      }
    }
    check?.call(tally);
  });
}
