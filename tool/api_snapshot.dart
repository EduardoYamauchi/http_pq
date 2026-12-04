// Writes the public API of the package as text and compares it with the
// snapshot kept in the repository.
//
// The snapshot lists every public class, constructor, method, field and
// constant that the three libraries of the package export, with its full
// signature: `http_pq.dart`, `io.dart` and `web.dart`. CI fails when the
// source and the snapshot disagree, so a change to the API is always a
// visible, deliberate edit of that file and never an accident.
//
// Usage, from the root of the package:
//
//   dart run tool/api_snapshot.dart           # print the API
//   dart run tool/api_snapshot.dart --check   # fail if the snapshot is stale
//   dart run tool/api_snapshot.dart --write   # update the snapshot
//
// The API is read from the source text with a small scanner, without the
// analyzer, so the tool has no dependencies. The scanner knows the
// declarations this package uses. It stops with an error on source it does
// not understand instead of guessing.

import 'dart:io';

/// Where the snapshot lives, relative to the root of the package.
const String snapshotPath = 'doc/public_api.txt';

const List<String> _entryPoints = ['http_pq.dart', 'io.dart', 'web.dart'];

const String _header = '''
# Public API of package http_pq, one section for each of its libraries.
#
# Written by `dart run tool/api_snapshot.dart --write`. Do not edit by hand.
# CI compares this file with the source. A difference means the public API
# changed: check that the change is intended, then update this file in the
# same commit. Removing or changing a line is a breaking change.
''';

void main(List<String> arguments) {
  final api = describePublicApi();
  final snapshot = File(snapshotPath);
  switch (arguments) {
    case []:
      stdout.write(api);
    case ['--write']:
      snapshot.writeAsStringSync(api);
      stdout.writeln('Wrote $snapshotPath.');
    case ['--check']:
      final expected = snapshot.existsSync() ? snapshot.readAsStringSync() : '';
      if (expected == api) {
        stdout.writeln('The public API matches $snapshotPath.');
        return;
      }
      stderr.writeln('The public API differs from $snapshotPath:\n');
      for (final line in differences(expected, api)) {
        stderr.writeln(line);
      }
      stderr.writeln(
        '\nIf the change is intended, run '
        '`dart run tool/api_snapshot.dart --write` and commit the result.',
      );
      exitCode = 1;
    default:
      stderr.writeln(
        'Usage: dart run tool/api_snapshot.dart [--check|--write]',
      );
      exitCode = 64;
  }
}

/// Describes the public API of the package whose root is [root].
String describePublicApi({String root = '.'}) {
  final buffer = StringBuffer(_header);
  for (final entryPoint in _entryPoints) {
    final entry = File('$root/lib/$entryPoint').readAsStringSync();
    final entries = <_Entry>[];
    for (final declaration in _scan(_tokenize(entry))) {
      final tokens = declaration.tokens;
      if (tokens.first.text != 'export') continue;
      final path = tokens[1].text.substring(1, tokens[1].text.length - 1);
      final shown = _shownNames(tokens);
      final source = File('$root/lib/$path').readAsStringSync();
      for (final exported in _entriesOf(source)) {
        if (shown == null || shown.contains(exported.name)) {
          entries.add(exported);
        }
      }
    }
    entries.sort((a, b) => a.name.compareTo(b.name));
    buffer
      ..writeln()
      ..writeln('## package:http_pq/$entryPoint');
    _write(buffer, entries);
  }
  return buffer.toString();
}

/// The names after `show` in an export directive, or `null` if the
/// directive exports everything.
Set<String>? _shownNames(List<_Token> tokens) {
  if (tokens.length == 2) return null;
  if (tokens[2].text != 'show') {
    throw const FormatException('An export with hide is not supported');
  }
  return {
    for (final token in tokens.skip(3))
      if (token.text != ',') token.text,
  };
}

List<_Entry> _entriesOf(String source) => [
  for (final declaration in _scan(_tokenize(source))) ?_describe(declaration),
];

void _write(StringBuffer buffer, List<_Entry> entries) {
  for (final entry in entries) {
    buffer
      ..writeln()
      ..writeln(entry.text);
    for (final member in entry.members) {
      buffer.writeln('  ${member.text}');
    }
  }
}

/// Describes the public declarations of the Dart [sources].
String describeSources(List<String> sources) {
  final entries = <_Entry>[for (final source in sources) ..._entriesOf(source)]
    ..sort((a, b) => a.name.compareTo(b.name));
  final buffer = StringBuffer(_header);
  _write(buffer, entries);
  return buffer.toString();
}

/// The lines that [expected] and [actual] do not share: `-` for a line only
/// in [expected], `+` for a line only in [actual].
List<String> differences(String expected, String actual) {
  final before = expected.split('\n');
  final after = actual.split('\n');
  return [
    for (final line in before)
      if (!after.contains(line)) '- $line',
    for (final line in after)
      if (!before.contains(line)) '+ $line',
  ];
}

/// One token of Dart source: an identifier, a literal or a punctuation
/// mark. [spaced] says whether whitespace or a comment came before it.
typedef _Token = ({String text, bool spaced});

/// A declaration as the scanner found it: the tokens of its signature, the
/// tokens of its initializer if it has one, and for a class or an enum the
/// declarations inside it.
final class _Declaration {
  _Declaration(this.tokens, {this.initializer = const [], this.body});

  final List<_Token> tokens;
  final List<_Token> initializer;
  final List<_Declaration>? body;
}

/// One line of the description, with the lines of its members.
final class _Entry {
  _Entry(this.name, this.text, [this.members = const []]);

  final String name;
  final String text;
  final List<_Entry> members;
}

const Set<String> _directives = {'import', 'export', 'library', 'part'};
const Set<String> _typeKeywords = {'class', 'enum', 'mixin', 'extension'};
const Set<String> _notInstantiable = {'abstract', 'sealed', 'mixin', 'enum'};

final RegExp _identifier = RegExp(r'^[A-Za-z_$][A-Za-z0-9_$]*$');

/// Splits [source] into tokens and drops the comments.
List<_Token> _tokenize(String source) {
  final tokens = <_Token>[];
  final identifierStart = RegExp(r'[A-Za-z_$]');
  final identifierPart = RegExp(r'[A-Za-z0-9_$]');
  final digit = RegExp('[0-9]');
  const operators = [
    '>>>=', '...', '>>>', '??=', '<<=', '>>=', '~/=', //
    '=>', '==', '!=', '<=', '>=', '??', '?.', '&&', '||', '++', '--', '+=',
    '-=', '*=', '/=', '%=', '|=', '&=', '^=', '<<', '>>', '~/', '..',
  ];
  var spaced = false;
  var i = 0;

  void add(int end) {
    tokens.add((text: source.substring(i, end), spaced: spaced));
    spaced = false;
    i = end;
  }

  while (i < source.length) {
    final char = source[i];
    if (char.trim().isEmpty) {
      spaced = true;
      i++;
    } else if (source.startsWith('//', i)) {
      final end = source.indexOf('\n', i);
      spaced = true;
      i = end < 0 ? source.length : end;
    } else if (source.startsWith('/*', i)) {
      var depth = 0;
      do {
        if (source.startsWith('/*', i)) {
          depth++;
          i += 2;
        } else if (source.startsWith('*/', i)) {
          depth--;
          i += 2;
        } else {
          i++;
        }
        if (i > source.length) {
          throw const FormatException('A block comment is not closed');
        }
      } while (depth > 0);
      spaced = true;
    } else if (char == "'" || char == '"') {
      add(_endOfString(source, i, isRaw: false));
    } else if (char == 'r' &&
        i + 1 < source.length &&
        (source[i + 1] == "'" || source[i + 1] == '"')) {
      add(_endOfString(source, i + 1, isRaw: true));
    } else if (identifierStart.hasMatch(char)) {
      var end = i + 1;
      while (end < source.length && identifierPart.hasMatch(source[end])) {
        end++;
      }
      add(end);
    } else if (digit.hasMatch(char)) {
      var end = i + 1;
      while (end < source.length &&
          (identifierPart.hasMatch(source[end]) ||
              (source[end] == '.' &&
                  end + 1 < source.length &&
                  digit.hasMatch(source[end + 1])))) {
        end++;
      }
      add(end);
    } else {
      final operator = operators.firstWhere(
        (candidate) => source.startsWith(candidate, i),
        orElse: () => char,
      );
      add(i + operator.length);
    }
  }
  return tokens;
}

/// Returns the offset after the string literal whose opening quote is at
/// [start].
int _endOfString(String source, int start, {required bool isRaw}) {
  final quote = source[start];
  final delimiter = source.startsWith(quote * 3, start) ? quote * 3 : quote;
  var i = start + delimiter.length;
  while (i < source.length) {
    if (source.startsWith(delimiter, i)) return i + delimiter.length;
    if (!isRaw && source[i] == r'\') {
      i += 2;
    } else if (!isRaw && source.startsWith(r'${', i)) {
      // An interpolated expression can hold braces and strings of its own.
      var depth = 1;
      i += 2;
      while (i < source.length && depth > 0) {
        final char = source[i];
        if (char == "'" || char == '"') {
          i = _endOfString(source, i, isRaw: false);
          continue;
        }
        if (char == '{') depth++;
        if (char == '}') depth--;
        i++;
      }
    } else {
      i++;
    }
  }
  throw const FormatException('A string literal is not closed');
}

/// Splits [tokens] into the declarations of one scope: a file or the body
/// of a class.
List<_Declaration> _scan(List<_Token> tokens, {bool isEnum = false}) {
  final declarations = <_Declaration>[];
  var current = <_Token>[];
  var depth = 0;
  var i = 0;

  /// The index of the bracket that closes the one at [open].
  int closing(int open) {
    var nesting = 0;
    for (var j = open; j < tokens.length; j++) {
      final text = tokens[j].text;
      if (text == '{' || text == '(' || text == '[') nesting++;
      if (text == '}' || text == ')' || text == ']') nesting--;
      if (nesting == 0) return j;
    }
    throw const FormatException('A bracket is not closed');
  }

  /// The index of the first token in [ends] at or after [from], outside
  /// any bracket.
  int next(int from, Set<String> ends) {
    var j = from;
    while (j < tokens.length && !ends.contains(tokens[j].text)) {
      final text = tokens[j].text;
      j = text == '{' || text == '(' || text == '[' ? closing(j) + 1 : j + 1;
    }
    if (j >= tokens.length) {
      throw FormatException('Expected one of $ends');
    }
    return j;
  }

  void finish({List<_Token> initializer = const [], List<_Declaration>? body}) {
    if (current.isNotEmpty) {
      declarations.add(
        _Declaration(current, initializer: initializer, body: body),
      );
    }
    current = <_Token>[];
  }

  if (isEnum) {
    // The values come first, separated by commas and closed by a semicolon
    // when members follow.
    while (i < tokens.length && tokens[i].text != ';') {
      final start = i;
      while (i < tokens.length && !const {',', ';'}.contains(tokens[i].text)) {
        final text = tokens[i].text;
        i = text == '(' ? closing(i) + 1 : i + 1;
      }
      current = tokens.sublist(start, start + 1);
      finish();
      if (i < tokens.length && tokens[i].text == ',') i++;
    }
    i++;
  }

  while (i < tokens.length) {
    final text = tokens[i].text;
    if (depth == 0) {
      final isTypedef = current.isNotEmpty && current.first.text == 'typedef';
      final hasParameters = current.any((token) => token.text == '(');
      if (text == ';') {
        finish();
        i++;
        continue;
      }
      if (text == '{') {
        final end = closing(i);
        final keyword = _withoutAnnotations(current)
            .takeWhile((token) => token.text != '(')
            .where((token) => _typeKeywords.contains(token.text));
        if (keyword.isNotEmpty) {
          finish(
            body: _scan(
              tokens.sublist(i + 1, end),
              isEnum: keyword.first.text == 'enum',
            ),
          );
        } else {
          finish();
        }
        i = end + 1;
        continue;
      }
      if (text == '=>') {
        final end = next(i, const {';'});
        finish();
        i = end + 1;
        continue;
      }
      if (text == '=' && !isTypedef) {
        final end = next(i, const {';'});
        finish(initializer: tokens.sublist(i + 1, end));
        i = end + 1;
        continue;
      }
      if (text == ':' && hasParameters) {
        // The initializer list of a constructor, then a body or nothing.
        final end = next(i, const {';', '{'});
        finish();
        i = (tokens[end].text == '{' ? closing(end) : end) + 1;
        continue;
      }
    }
    if (text == '(' || text == '[' || text == '{') depth++;
    if (text == ')' || text == ']' || text == '}') depth--;
    current.add(tokens[i]);
    i++;
  }
  if (current.isNotEmpty || depth != 0) {
    throw FormatException('A declaration is not closed: ${_join(current)}');
  }
  return declarations;
}

/// Turns a declaration into its line of the description, or returns `null`
/// for a directive or a private declaration.
_Entry? _describe(_Declaration declaration, {String? enclosingClass}) {
  var tokens = declaration.tokens;
  // `@override` says nothing about the API. Other annotations stay.
  while (tokens.length >= 2 &&
      tokens[0].text == '@' &&
      tokens[1].text == 'override') {
    tokens = tokens.sublist(2);
  }
  if (tokens.isEmpty || _directives.contains(tokens.first.text)) return null;
  // Whether a body is asynchronous is not part of the signature.
  while (tokens.length > 1 &&
      const {'async', 'sync', '*'}.contains(tokens.last.text)) {
    tokens = tokens.sublist(0, tokens.length - 1);
  }
  final text = _join(tokens);
  tokens = _withoutAnnotations(tokens);

  final body = declaration.body;
  if (body != null) {
    final keyword = tokens.indexWhere((t) => _typeKeywords.contains(t.text));
    final name = tokens[keyword + 1].text;
    if (name.startsWith('_')) return null;
    final isEnum = tokens[keyword].text == 'enum';
    final members = [
      for (final member in body) ?_describe(member, enclosingClass: name),
    ]..sort((a, b) => a.name.compareTo(b.name));
    final hasConstructor = body.any((member) => _isConstructor(member, name));
    final canBeInstantiated = !tokens
        .take(keyword + 1)
        .any((token) => _notInstantiable.contains(token.text));
    return _Entry(name, text, [
      if (!hasConstructor && canBeInstantiated && !isEnum)
        _Entry(name, '$name() (implicit)'),
      ...members,
    ]);
  }

  final String name;
  // A declaration that ends with a name is a field or a getter. Its type
  // may be a function type, whose parentheses are not a parameter list.
  final endsWithName =
      tokens.first.text != 'typedef' && _identifier.hasMatch(tokens.last.text);
  final open = endsWithName
      ? -1
      : tokens.indexWhere((token) => token.text == '(');
  if (tokens.first.text == 'typedef') {
    name = tokens[1].text;
  } else if (open > 0) {
    final isNamed = open >= 2 && tokens[open - 2].text == '.';
    name = isNamed
        ? '${tokens[open - 3].text}.${tokens[open - 1].text}'
        : tokens[open - 1].text;
    if (tokens[open - 1].text.startsWith('_')) return null;
  } else {
    name = tokens.last.text;
  }
  if (name.startsWith('_')) return null;
  if (tokens.first.text != 'typedef' &&
      open > 0 &&
      !_identifier.hasMatch(tokens[open - 1].text)) {
    final isOperator = open >= 2 && tokens[open - 2].text == 'operator';
    if (!isOperator) {
      throw FormatException('Cannot name the declaration: $text');
    }
  }

  // The value of a constant is part of the API: it is compiled into the
  // code that uses it.
  final isConstant = tokens.any((token) => token.text == 'const') && open < 0;
  final value = isConstant ? ' = ${_join(declaration.initializer)}' : '';
  return _Entry(name, '$text$value');
}

/// Returns [tokens] without the annotations in front of the declaration.
List<_Token> _withoutAnnotations(List<_Token> tokens) {
  var start = 0;
  while (start < tokens.length && tokens[start].text == '@') {
    start += 2;
    while (start + 1 < tokens.length && tokens[start].text == '.') {
      start += 2;
    }
    if (start < tokens.length && tokens[start].text == '(') {
      var depth = 0;
      do {
        if (tokens[start].text == '(') depth++;
        if (tokens[start].text == ')') depth--;
        start++;
      } while (depth > 0 && start < tokens.length);
    }
  }
  return tokens.sublist(start < tokens.length ? start : tokens.length);
}

bool _isConstructor(_Declaration member, String className) {
  final tokens = _withoutAnnotations(member.tokens);
  final open = tokens.indexWhere((token) => token.text == '(');
  if (open < 1) return false;
  final before = tokens
      .take(open)
      .where((t) => !const {'const', 'factory', 'external'}.contains(t.text))
      .toList();
  return before.first.text == className &&
      (before.length == 1 || (before.length == 3 && before[1].text == '.'));
}

/// Writes [tokens] on one line, with one space where the source had any
/// whitespace and without the trailing commas the formatter adds.
String _join(List<_Token> tokens) {
  final buffer = StringBuffer();
  for (final (index, token) in tokens.indexed) {
    if (index > 0 && token.spaced) buffer.write(' ');
    buffer.write(token.text);
  }
  return buffer
      .toString()
      .replaceAllMapped(RegExp(r',\s*([)\]}])'), (match) => match[1]!)
      .replaceAllMapped(RegExp(r'([(\[{])\s+'), (match) => match[1]!)
      .replaceAllMapped(RegExp(r'\s+([)\]}])'), (match) => match[1]!);
}
