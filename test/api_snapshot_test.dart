@TestOn('vm')
library;

import 'dart:io';

import 'package:test/test.dart';

import '../tool/api_snapshot.dart';

/// The lines of the description of [source], without the header.
List<String> _describe(String source) => describeSources([source])
    .split('\n')
    .where((line) => line.isNotEmpty && !line.startsWith('#'))
    .toList();

void main() {
  test('the public API matches the snapshot', () {
    final snapshot = File(snapshotPath);
    if (!snapshot.existsSync()) {
      markTestSkipped('$snapshotPath is not part of this copy of the package');
      return;
    }
    final expected = snapshot.readAsStringSync();
    final actual = describePublicApi();
    expect(
      differences(expected, actual),
      isEmpty,
      reason:
          'The public API changed. If that is intended, run '
          '`dart run tool/api_snapshot.dart --write` and commit the result.',
    );
    expect(actual, expected);
  });

  group('the scanner', () {
    test('lists public members with their full signatures', () {
      expect(
        _describe('''
/// Documentation is not part of the description.
abstract final class Box<T extends Object> implements Comparable<Box<T>> {
  /// A constant.
  static const int size = 4 * 8;
  static final List<int> cache = [1, 2];
  final T? value;
  int get length => 1;
  set length(int value) {}
  static Uint8List seal({
    required Uint8List nonce,
    Uint8List? associatedData,
    bool hedged = true,
  }) {
    return nonce;
  }
  @override
  int compareTo(Box<T> other) => 0;
  @Deprecated('Use seal')
  void close([int code = 0]);
  bool operator ==(Object other) => true;
}
'''),
        [
          'abstract final class Box<T extends Object> '
              'implements Comparable<Box<T>>',
          '  bool operator ==(Object other)',
          '  static final List<int> cache',
          "  @Deprecated('Use seal') void close([int code = 0])",
          '  int compareTo(Box<T> other)',
          '  int get length',
          '  set length(int value)',
          '  static Uint8List seal({required Uint8List nonce, '
              'Uint8List? associatedData, bool hedged = true})',
          '  static const int size = 4 * 8',
          '  final T? value',
        ],
      );
    });

    test('leaves out private declarations and directives', () {
      expect(
        _describe('''
library;
import 'dart:io';
export 'other.dart';
part 'part.dart';
const int _hidden = 1;
int _helper() => 2;
final class _Private { void visible() {} }
final class Public {
  Public._(this._field);
  final int _field;
  int _method() => _field;
  static const _table = [1];
}
'''),
        ['final class Public'],
      );
    });

    test('tells constructors apart', () {
      expect(
        _describe('''
class Plain {}
class Named {
  const Named(this.a) : b = a + 1, assert(a > 0);
  factory Named.zero() => const Named(0);
  Named.from(Map<String, int> map) : a = map['a']!, b = 0 { print('x'); }
  final int a;
  final int b;
}
abstract class Base {}
sealed class Closed {}
@immutable
@Deprecated('Use Named')
final class Old { @visibleForTesting Old.named(); }
'''),
        [
          'abstract class Base',
          'sealed class Closed',
          'class Named',
          '  const Named(this.a)',
          '  Named.from(Map<String, int> map)',
          '  factory Named.zero()',
          '  final int a',
          '  final int b',
          "@immutable @Deprecated('Use Named') final class Old",
          '  @visibleForTesting Old.named()',
          'class Plain',
          '  Plain() (implicit)',
        ],
      );
    });

    test('reads enums, typedefs and top-level members', () {
      expect(
        _describe('''
enum Level { low, high(2); const Level([this.weight = 1]); final int weight; }
enum Flag { on, off }
typedef Pair = ({int first, int second});
typedef Callback = void Function(int code, {String? reason});
const String version = '1.0';
int add(int a, int b) => a + b;
String? cached;
'''),
        [
          'typedef Callback = void Function(int code, {String? reason})',
          'enum Flag',
          '  off',
          '  on',
          'enum Level',
          '  const Level([this.weight = 1])',
          '  high',
          '  low',
          '  final int weight',
          'typedef Pair = ({int first, int second})',
          'int add(int a, int b)',
          'String? cached',
          "const String version = '1.0'",
        ],
      );
    });

    test('names a field of a function type by the field', () {
      expect(
        _describe('''
class Hooks {
  Hooks(this.onDone, this._clock);
  final void Function(int code)? onDone;
  final DateTime Function() _clock;
  Future<int> run() async { return 1; }
  Stream<int> all() async* { yield 1; }
}
'''),
        [
          'class Hooks',
          '  Hooks(this.onDone, this._clock)',
          '  Stream<int> all()',
          '  final void Function(int code)? onDone',
          '  Future<int> run()',
        ],
      );
    });

    test('is not confused by braces in strings and comments', () {
      expect(
        _describe(r'''
class Tricky {
  // A comment with a brace: {
  /* A block comment /* nested */ with one too: } */
  String a() { return '} ${[1, 2].map((e) => '{$e}').join("}")} {'; }
  String b() => """
    } a multi-line string
  """;
  String c() => r'${';
  int d() => 1 >> 2;
}
'''),
        [
          'class Tricky',
          '  Tricky() (implicit)',
          '  String a()',
          '  String b()',
          '  String c()',
          '  int d()',
        ],
      );
    });

    test('does not depend on line breaks or trailing commas', () {
      const compact = 'void f(int a, {int? b}) {}';
      const spread = '''
void f(
  int a, {
  int? b,
}) {}
''';
      expect(_describe(spread), _describe(compact));
    });

    test('stops on source it cannot read', () {
      for (final source in [
        'class Open {',
        "const a = 'open;",
        '/* open',
        'void f(',
      ]) {
        expect(
          () => describeSources([source]),
          throwsFormatException,
          reason: source,
        );
      }
    });
  });

  group('the libraries', () {
    test('each has a section, and a show clause limits what is listed', () {
      final api = describePublicApi();
      final sections = api.split('\n## ');
      expect(sections.skip(1).map((section) => section.split('\n').first), [
        'package:http_pq/http_pq.dart',
        'package:http_pq/io.dart',
        'package:http_pq/web.dart',
      ]);
      // lib/src/keys.dart also declares functions for the package itself.
      expect(sections[1], contains('final class PqSigningKey'));
      expect(api, isNot(contains('signWithKey')));
      expect(api, isNot(contains('decapsulationKeyOf')));
      // No private member is listed.
      expect(RegExp(r'\b_[a-z]').hasMatch(api), isFalse);
    });
  });

  group('the comparison', () {
    test('marks removed and added lines', () {
      expect(differences('a\nb\nc\n', 'a\nc\nd\n'), ['- b', '+ d']);
      expect(differences('a\n', 'a\n'), isEmpty);
    });

    test('notices a breaking change', () {
      const before = 'class A { static int f(int a, {bool b = false}) => 1; }';
      const after = 'class A { static int f(int a, {required bool b}) => 1; }';
      expect(differences(describeSources([before]), describeSources([after])), [
        '-   static int f(int a, {bool b = false})',
        '+   static int f(int a, {required bool b})',
      ]);
    });
  });
}
