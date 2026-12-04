// Guards the promise that this package has one runtime dependency.

@TestOn('vm')
library;

import 'dart:io';

import 'package:test/test.dart';

/// The top-level sections of a pubspec, each with the keys one level
/// below it. Lines between the markers of a temporary override are
/// skipped.
Map<String, List<String>> sectionsOf(String pubspec) {
  final sections = <String, List<String>>{};
  String? current;
  var skipping = false;
  for (final line in pubspec.split('\n')) {
    if (line.contains('BEGIN TEMPORARY OVERRIDE')) skipping = true;
    if (line.contains('END TEMPORARY OVERRIDE')) {
      skipping = false;
      continue;
    }
    if (skipping || line.trim().isEmpty || line.trimLeft().startsWith('#')) {
      continue;
    }
    final top = RegExp(r'^([A-Za-z_]+):').firstMatch(line);
    if (top != null) {
      current = top.group(1);
      sections[current!] = [];
      continue;
    }
    final nested = RegExp(r'^  ([A-Za-z0-9_]+):').firstMatch(line);
    if (nested != null && current != null) {
      sections[current]!.add(nested.group(1)!);
    }
  }
  return sections;
}

void main() {
  final sections = sectionsOf(File('pubspec.yaml').readAsStringSync());

  test('the only runtime dependency is cnsa', () {
    expect(sections['dependencies'], ['cnsa']);
  });

  test('the development dependencies are lints and test', () {
    expect(sections['dev_dependencies'], unorderedEquals(['lints', 'test']));
  });

  test('no dependency is overridden', () {
    expect(sections.containsKey('dependency_overrides'), isFalse);
  });

  test('the parser of this test sees what it has to see', () {
    final parsed = sectionsOf('''
name: example
dependencies:
  cnsa: ^1.0.0
  # a comment
  other:
    path: ../other
dev_dependencies:
  test: any
# BEGIN TEMPORARY OVERRIDE
dependency_overrides:
  cnsa:
    path: ../cnsa
# END TEMPORARY OVERRIDE
''');
    expect(parsed['dependencies'], ['cnsa', 'other']);
    expect(parsed['dev_dependencies'], ['test']);
    expect(parsed.containsKey('dependency_overrides'), isFalse);
  });

  test('lib/ imports nothing but the SDK, cnsa and itself', () {
    final imports = <String>{};
    for (final file in Directory('lib').listSync(recursive: true)) {
      if (file is! File || !file.path.endsWith('.dart')) continue;
      for (final match in RegExp(
        r'''^\s*(?:import|export|if \([a-z._]+\))\s+'([^']+)''',
        multiLine: true,
      ).allMatches(file.readAsStringSync())) {
        final uri = match.group(1)!;
        if (uri.startsWith('dart:')) {
          imports.add(uri);
        } else if (uri.startsWith('package:')) {
          imports.add(uri.substring(0, uri.indexOf('/')));
        }
      }
    }
    final packages = imports.where((uri) => uri.startsWith('package:'));
    expect(packages, ['package:cnsa']);
    expect(imports, contains('dart:typed_data'));
  });
}
