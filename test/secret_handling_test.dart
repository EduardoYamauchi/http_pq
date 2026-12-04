// Guards two properties of the code that handles secrets, at the level of
// the source text.
//
// The Base64 code of this package uses a lookup table and branches on the
// characters. That is fine for what it encodes and decodes: signatures,
// digests, sealed content and nonces, which all travel in the clear. The
// first test fails if a file that handles keys or shared secrets starts to
// import it.
//
// The second test fails if a division operator appears in those files. The
// time a processor takes to divide can depend on the operands.

@TestOn('vm')
library;

import 'dart:io';

import 'package:test/test.dart';

/// The files that see a seed, a shared secret or a key derived from one.
const List<String> secretFiles = [
  'lib/src/keys.dart',
  'lib/src/internal/bytes.dart',
  'lib/src/internal/hkdf.dart',
  'lib/src/internal/hpke.dart',
  'lib/src/internal/sealing.dart',
];

/// [source] without its comments.
String withoutComments(String source) => source
    .split('\n')
    .where((line) => !line.trimLeft().startsWith('//'))
    .join('\n');

void main() {
  test('the Base64 code is imported by code for public data only', () {
    final importers = <String>[];
    for (final file in Directory('lib').listSync(recursive: true)) {
      if (file is! File || !file.path.endsWith('.dart')) continue;
      if (file.readAsStringSync().contains("base64.dart'")) {
        importers.add(file.path.replaceAll(r'\', '/'));
      }
    }
    importers.sort();
    expect(importers, [
      'lib/src/client.dart',
      'lib/src/internal/structured_fields.dart',
    ]);
  });

  test('the files that handle secrets exist and do not divide', () {
    final division = RegExp(r'~/|[^%]%[^%]');
    for (final path in secretFiles) {
      final source = withoutComments(File(path).readAsStringSync());
      expect(source, isNotEmpty, reason: path);
      expect(division.hasMatch(source), isFalse, reason: path);
    }
  });

  test('the scan for division sees what it has to see', () {
    final division = RegExp(r'~/|[^%]%[^%]');
    expect(division.hasMatch(withoutComments('final a = b ~/ c;')), isTrue);
    expect(division.hasMatch(withoutComments('final a = b % c;')), isTrue);
    expect(division.hasMatch(withoutComments('// 50% of b ~/ c')), isFalse);
    expect(division.hasMatch(withoutComments('final a = b >> 2;')), isFalse);
  });
}
