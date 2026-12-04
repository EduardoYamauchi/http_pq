// Structured Field Values for HTTP (RFC 9651).
//
// The parsing functions follow the algorithms of section 4.2 step by step
// and the serializing functions those of section 4.1. The parsers return
// `null` for input that is not valid and never throw.

import 'dart:convert';
import 'dart:typed_data';

import 'base64.dart';

/// Largest magnitude of an Integer (RFC 9651, section 3.3.1) and of a
/// Decimal counted in thousandths (section 3.3.2).
const int _maxMagnitude = 999999999999999;

/// A bare Item (RFC 9651, section 3.3).
sealed class SfBareItem {
  const SfBareItem();
}

/// An Integer (RFC 9651, section 3.3.1).
final class SfInteger extends SfBareItem {
  /// Creates an Integer.
  const SfInteger(this.value);

  /// The number.
  final int value;
}

/// A Decimal (RFC 9651, section 3.3.2).
///
/// A Decimal has at most three fractional digits, so it is kept as a whole
/// number of thousandths. That is exact, on the web as well.
final class SfDecimal extends SfBareItem {
  /// Creates a Decimal from a number of thousandths.
  const SfDecimal(this.thousandths);

  /// The number multiplied by 1000.
  final int thousandths;
}

/// A String (RFC 9651, section 3.3.3).
final class SfString extends SfBareItem {
  /// Creates a String.
  const SfString(this.value);

  /// The text, without quotes and escapes.
  final String value;
}

/// A Token (RFC 9651, section 3.3.4).
final class SfToken extends SfBareItem {
  /// Creates a Token.
  const SfToken(this.value);

  /// The text of the token.
  final String value;
}

/// A Byte Sequence (RFC 9651, section 3.3.5).
final class SfBytes extends SfBareItem {
  /// Creates a Byte Sequence.
  const SfBytes(this.value);

  /// The decoded bytes.
  final Uint8List value;
}

/// A Boolean (RFC 9651, section 3.3.6).
final class SfBoolean extends SfBareItem {
  /// Creates a Boolean.
  const SfBoolean(this.value);

  /// The truth value.
  // The name mirrors the other bare items.
  // ignore: avoid_positional_boolean_parameters
  final bool value;
}

/// A Date (RFC 9651, section 3.3.7).
final class SfDate extends SfBareItem {
  /// Creates a Date.
  const SfDate(this.seconds);

  /// Seconds since the Unix epoch.
  final int seconds;
}

/// A Display String (RFC 9651, section 3.3.8).
final class SfDisplayString extends SfBareItem {
  /// Creates a Display String.
  const SfDisplayString(this.value);

  /// The Unicode text.
  final String value;
}

/// A member of a List or a Dictionary: an [SfItem] or an [SfInnerList].
sealed class SfMember {
  const SfMember(this.parameters);

  /// The Parameters (RFC 9651, section 3.1.2), in the order they appeared.
  final Map<String, SfBareItem> parameters;
}

/// An Item with its Parameters (RFC 9651, section 3.3).
final class SfItem extends SfMember {
  /// Creates an Item.
  const SfItem(this.value, [super.parameters = const {}]);

  /// The bare Item.
  final SfBareItem value;
}

/// An Inner List with its Parameters (RFC 9651, section 3.1.1).
final class SfInnerList extends SfMember {
  /// Creates an Inner List.
  const SfInnerList(this.items, [super.parameters = const {}]);

  /// The Items of the list.
  final List<SfItem> items;
}

/// Thrown inside the parser and caught at its entry points.
final class _Failure implements Exception {
  const _Failure();
}

/// Thrown when a value cannot be written as a Structured Field.
///
/// This is a programming error of the caller, not a reaction to received
/// data: every value a parser of this file returned can be serialized.
final class SfSerializationError extends Error {
  /// Creates the error with a description of the offending value.
  SfSerializationError(this.message);

  /// What could not be serialized.
  final String message;

  @override
  String toString() => 'SfSerializationError: $message';
}

const int _sp = 0x20;
const int _htab = 0x09;
const int _dquote = 0x22;
const int _backslash = 0x5c;

bool _isDigit(int c) => c >= 0x30 && c <= 0x39;
bool _isLcAlpha(int c) => c >= 0x61 && c <= 0x7a;
bool _isAlpha(int c) => _isLcAlpha(c) || (c >= 0x41 && c <= 0x5a);

bool _isKeyChar(int c) =>
    _isLcAlpha(c) ||
    _isDigit(c) ||
    c == 0x5f || // _
    c == 0x2d || // -
    c == 0x2e || // .
    c == 0x2a; // *

/// The `tchar` rule of HTTP, which RFC 9651, section 3.3.4 uses for Tokens.
bool _isTchar(int c) =>
    _isAlpha(c) ||
    _isDigit(c) ||
    c == 0x21 || // !
    (c >= 0x23 && c <= 0x27) || // # $ % & '
    c == 0x2a || // *
    c == 0x2b || // +
    c == 0x2d || // -
    c == 0x2e || // .
    c == 0x5e || // ^
    c == 0x5f || // _
    c == 0x60 || // `
    c == 0x7c || // |
    c == 0x7e; // ~

bool _isTokenChar(int c) => _isTchar(c) || c == 0x3a || c == 0x2f;

final class _Parser {
  _Parser(this.input);

  final String input;
  int position = 0;

  bool get atEnd => position >= input.length;

  /// The next code unit, or -1 at the end of the input.
  int get peek => atEnd ? -1 : input.codeUnitAt(position);

  int consume() => input.codeUnitAt(position++);

  void skipSp() {
    while (peek == _sp) {
      position++;
    }
  }

  void skipOws() {
    while (peek == _sp || peek == _htab) {
      position++;
    }
  }

  /// RFC 9651, section 4.2, steps 2 and 6 to 8.
  T topLevel<T>(T Function() parse) {
    skipSp();
    final output = parse();
    skipSp();
    if (!atEnd) throw const _Failure();
    return output;
  }

  /// RFC 9651, section 4.2.1.
  List<SfMember> list() {
    final members = <SfMember>[];
    while (!atEnd) {
      members.add(itemOrInnerList());
      skipOws();
      if (atEnd) return members;
      if (consume() != 0x2c) throw const _Failure();
      skipOws();
      if (atEnd) throw const _Failure();
    }
    return members;
  }

  /// RFC 9651, section 4.2.1.1.
  SfMember itemOrInnerList() => peek == 0x28 ? innerList() : item();

  /// RFC 9651, section 4.2.1.2.
  SfInnerList innerList() {
    if (peek != 0x28) throw const _Failure();
    position++;
    final items = <SfItem>[];
    while (!atEnd) {
      skipSp();
      if (peek == 0x29) {
        position++;
        return SfInnerList(items, parameters());
      }
      items.add(item());
      if (peek != _sp && peek != 0x29) throw const _Failure();
    }
    throw const _Failure();
  }

  /// RFC 9651, section 4.2.2.
  Map<String, SfMember> dictionary() {
    final dictionary = <String, SfMember>{};
    while (!atEnd) {
      final thisKey = key();
      final SfMember member;
      if (peek == 0x3d) {
        position++;
        member = itemOrInnerList();
      } else {
        member = SfItem(const SfBoolean(true), parameters());
      }
      // A repeated key keeps its first position and takes the last value.
      dictionary[thisKey] = member;
      skipOws();
      if (atEnd) return dictionary;
      if (consume() != 0x2c) throw const _Failure();
      skipOws();
      if (atEnd) throw const _Failure();
    }
    return dictionary;
  }

  /// RFC 9651, section 4.2.3.
  SfItem item() {
    final value = bareItem();
    return SfItem(value, parameters());
  }

  /// RFC 9651, section 4.2.3.1.
  SfBareItem bareItem() {
    final c = peek;
    if (c == 0x2d || _isDigit(c)) return integerOrDecimal();
    if (c == _dquote) return SfString(string());
    if (_isAlpha(c) || c == 0x2a) return SfToken(token());
    if (c == 0x3a) return SfBytes(byteSequence());
    if (c == 0x3f) return SfBoolean(boolean());
    if (c == 0x40) return date();
    if (c == 0x25) return SfDisplayString(displayString());
    throw const _Failure();
  }

  /// RFC 9651, section 4.2.3.2.
  Map<String, SfBareItem> parameters() {
    final parameters = <String, SfBareItem>{};
    while (peek == 0x3b) {
      position++;
      skipSp();
      final paramKey = key();
      SfBareItem paramValue = const SfBoolean(true);
      if (peek == 0x3d) {
        position++;
        paramValue = bareItem();
      }
      parameters[paramKey] = paramValue;
    }
    return parameters;
  }

  /// RFC 9651, section 4.2.3.3.
  String key() {
    if (!_isLcAlpha(peek) && peek != 0x2a) throw const _Failure();
    final start = position;
    while (!atEnd && _isKeyChar(peek)) {
      position++;
    }
    return input.substring(start, position);
  }

  /// RFC 9651, section 4.2.4.
  SfBareItem integerOrDecimal() {
    var negative = false;
    if (peek == 0x2d) {
      position++;
      negative = true;
    }
    if (!_isDigit(peek)) throw const _Failure();
    final start = position;
    var dot = -1;
    while (!atEnd) {
      final c = peek;
      if (_isDigit(c)) {
        position++;
      } else if (dot < 0 && c == 0x2e) {
        if (position - start > 12) throw const _Failure();
        dot = position;
        position++;
      } else {
        break;
      }
      final length = position - start;
      if (dot < 0 && length > 15) throw const _Failure();
      if (dot >= 0 && length > 16) throw const _Failure();
    }
    if (dot < 0) {
      final value = int.parse(input.substring(start, position));
      // Zero has no sign. On the web, where integers are doubles, "-0"
      // would otherwise become a negative zero.
      return SfInteger(negative && value != 0 ? -value : value);
    }
    final fraction = input.substring(dot + 1, position);
    if (fraction.isEmpty || fraction.length > 3) throw const _Failure();
    final thousandths =
        int.parse(input.substring(start, dot)) * 1000 +
        int.parse(fraction.padRight(3, '0'));
    return SfDecimal(negative && thousandths != 0 ? -thousandths : thousandths);
  }

  /// RFC 9651, section 4.2.5.
  String string() {
    if (peek != _dquote) throw const _Failure();
    position++;
    final output = StringBuffer();
    while (!atEnd) {
      final c = consume();
      if (c == _backslash) {
        if (atEnd) throw const _Failure();
        final next = consume();
        if (next != _dquote && next != _backslash) throw const _Failure();
        output.writeCharCode(next);
      } else if (c == _dquote) {
        return output.toString();
      } else if (c < 0x20 || c >= 0x7f) {
        throw const _Failure();
      } else {
        output.writeCharCode(c);
      }
    }
    throw const _Failure();
  }

  /// RFC 9651, section 4.2.6.
  String token() {
    if (!_isAlpha(peek) && peek != 0x2a) throw const _Failure();
    final start = position;
    while (!atEnd && _isTokenChar(peek)) {
      position++;
    }
    return input.substring(start, position);
  }

  /// RFC 9651, section 4.2.7.
  Uint8List byteSequence() {
    if (peek != 0x3a) throw const _Failure();
    position++;
    final end = input.indexOf(':', position);
    if (end < 0) throw const _Failure();
    final content = input.substring(position, end);
    position = end + 1;
    // The decoder rejects characters outside ALPHA, DIGIT, "+", "/" and
    // "=", which is step 6.
    final bytes = base64DecodeLenient(content);
    if (bytes == null) throw const _Failure();
    return bytes;
  }

  /// RFC 9651, section 4.2.8.
  bool boolean() {
    if (peek != 0x3f) throw const _Failure();
    position++;
    if (peek == 0x31) {
      position++;
      return true;
    }
    if (peek == 0x30) {
      position++;
      return false;
    }
    throw const _Failure();
  }

  /// RFC 9651, section 4.2.9.
  SfDate date() {
    if (peek != 0x40) throw const _Failure();
    position++;
    final number = integerOrDecimal();
    if (number is! SfInteger) throw const _Failure();
    return SfDate(number.value);
  }

  /// RFC 9651, section 4.2.10.
  String displayString() {
    if (peek != 0x25) throw const _Failure();
    position++;
    if (peek != _dquote) throw const _Failure();
    position++;
    final bytes = <int>[];
    while (!atEnd) {
      final c = consume();
      if (c < 0x20 || c >= 0x7f) throw const _Failure();
      if (c == 0x25) {
        if (input.length - position < 2) throw const _Failure();
        final high = _lowerHexValue(consume());
        final low = _lowerHexValue(consume());
        if (high < 0 || low < 0) throw const _Failure();
        bytes.add((high << 4) | low);
      } else if (c == _dquote) {
        try {
          return utf8.decode(bytes);
        } on FormatException {
          throw const _Failure();
        }
      } else {
        bytes.add(c);
      }
    }
    throw const _Failure();
  }
}

int _lowerHexValue(int c) {
  if (_isDigit(c)) return c - 0x30;
  if (c >= 0x61 && c <= 0x66) return c - 0x61 + 10;
  return -1;
}

T? _parse<T>(String input, T Function(_Parser parser) parse) {
  // RFC 9651, section 4.2, step 1: the input must be ASCII.
  for (var i = 0; i < input.length; i++) {
    if (input.codeUnitAt(i) > 0x7f) return null;
  }
  final parser = _Parser(input);
  try {
    return parser.topLevel(() => parse(parser));
  } on _Failure {
    return null;
  }
}

/// Parses a field value as a Dictionary (RFC 9651, section 4.2.2).
///
/// Returns `null` if [input] is not a valid Dictionary. Never throws.
Map<String, SfMember>? parseSfDictionary(String input) =>
    _parse(input, (parser) => parser.dictionary());

/// Parses a field value as a List (RFC 9651, section 4.2.1).
///
/// Returns `null` if [input] is not a valid List. Never throws.
List<SfMember>? parseSfList(String input) =>
    _parse(input, (parser) => parser.list());

/// Parses a field value as an Item (RFC 9651, section 4.2.3).
///
/// Returns `null` if [input] is not a valid Item. Never throws.
SfItem? parseSfItem(String input) => _parse(input, (parser) => parser.item());

/// Serializes a List (RFC 9651, section 4.1.1).
///
/// An empty List has no serialization: the field is omitted. The result is
/// then the empty string.
String serializeSfList(List<SfMember> list) =>
    list.map(serializeSfMember).join(', ');

/// Serializes a Dictionary (RFC 9651, section 4.1.2).
///
/// An empty Dictionary has no serialization: the field is omitted. The
/// result is then the empty string.
String serializeSfDictionary(Map<String, SfMember> dictionary) {
  final output = StringBuffer();
  var first = true;
  for (final MapEntry(:key, value: member) in dictionary.entries) {
    if (!first) output.write(', ');
    first = false;
    output.write(_serializeKey(key));
    if (member case SfItem(value: SfBoolean(value: true))) {
      output.write(_serializeParameters(member.parameters));
    } else {
      output
        ..write('=')
        ..write(serializeSfMember(member));
    }
  }
  return output.toString();
}

/// Serializes an Item (RFC 9651, section 4.1.3) or an Inner List
/// (section 4.1.1.1) with its Parameters.
String serializeSfMember(SfMember member) => switch (member) {
  SfItem() =>
    serializeSfBareItem(member.value) + _serializeParameters(member.parameters),
  SfInnerList() =>
    '(${member.items.map(serializeSfMember).join(' ')})'
        '${_serializeParameters(member.parameters)}',
};

/// RFC 9651, section 4.1.1.2.
String _serializeParameters(Map<String, SfBareItem> parameters) {
  final output = StringBuffer();
  for (final MapEntry(:key, :value) in parameters.entries) {
    output
      ..write(';')
      ..write(_serializeKey(key));
    if (value case SfBoolean(value: true)) continue;
    output
      ..write('=')
      ..write(serializeSfBareItem(value));
  }
  return output.toString();
}

/// RFC 9651, section 4.1.1.3.
String _serializeKey(String key) {
  if (key.isEmpty) throw SfSerializationError('Empty key');
  final first = key.codeUnitAt(0);
  if (!_isLcAlpha(first) && first != 0x2a) {
    throw SfSerializationError('Invalid first character in a key');
  }
  for (var i = 0; i < key.length; i++) {
    if (!_isKeyChar(key.codeUnitAt(i))) {
      throw SfSerializationError('Invalid character in a key');
    }
  }
  return key;
}

/// Serializes a bare Item (RFC 9651, section 4.1.3.1).
String serializeSfBareItem(SfBareItem item) => switch (item) {
  SfInteger(:final value) => _serializeInteger(value),
  SfDecimal(:final thousandths) => _serializeDecimal(thousandths),
  SfString(:final value) => _serializeString(value),
  SfToken(:final value) => _serializeToken(value),
  SfBytes(:final value) => ':${base64Encode(value)}:',
  SfBoolean(:final value) => value ? '?1' : '?0',
  SfDate(:final seconds) => '@${_serializeInteger(seconds)}',
  SfDisplayString(:final value) => _serializeDisplayString(value),
};

/// RFC 9651, section 4.1.4.
String _serializeInteger(int value) {
  if (value < -_maxMagnitude || value > _maxMagnitude) {
    throw SfSerializationError('Integer out of range');
  }
  // A negative zero, which exists on the web, is written as zero.
  return value == 0 ? '0' : value.toString();
}

/// RFC 9651, section 4.1.5. The rounding of steps 1 and 2 happened when the
/// value was turned into thousandths.
String _serializeDecimal(int thousandths) {
  if (thousandths < -_maxMagnitude || thousandths > _maxMagnitude) {
    throw SfSerializationError('Decimal out of range');
  }
  final magnitude = thousandths.abs();
  final whole = magnitude ~/ 1000;
  var fraction = (magnitude % 1000).toString().padLeft(3, '0');
  while (fraction.length > 1 && fraction.endsWith('0')) {
    fraction = fraction.substring(0, fraction.length - 1);
  }
  return '${thousandths < 0 ? '-' : ''}$whole.$fraction';
}

/// RFC 9651, section 4.1.6.
String _serializeString(String value) {
  final output = StringBuffer('"');
  for (var i = 0; i < value.length; i++) {
    final c = value.codeUnitAt(i);
    if (c < 0x20 || c >= 0x7f) {
      throw SfSerializationError('Invalid character in a String');
    }
    if (c == _backslash || c == _dquote) output.write(r'\');
    output.writeCharCode(c);
  }
  output.write('"');
  return output.toString();
}

/// RFC 9651, section 4.1.7.
String _serializeToken(String value) {
  if (value.isEmpty) throw SfSerializationError('Empty Token');
  final first = value.codeUnitAt(0);
  if (!_isAlpha(first) && first != 0x2a) {
    throw SfSerializationError('Invalid first character in a Token');
  }
  for (var i = 0; i < value.length; i++) {
    if (!_isTokenChar(value.codeUnitAt(i))) {
      throw SfSerializationError('Invalid character in a Token');
    }
  }
  return value;
}

/// RFC 9651, section 4.1.11.
String _serializeDisplayString(String value) {
  // UTF-8 cannot encode a lone surrogate, and the encoder of dart:convert
  // would replace it without saying so.
  for (var i = 0; i < value.length; i++) {
    final c = value.codeUnitAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      final next = i + 1 < value.length ? value.codeUnitAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        throw SfSerializationError('Lone surrogate in a Display String');
      }
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw SfSerializationError('Lone surrogate in a Display String');
    }
  }
  const digits = '0123456789abcdef';
  final output = StringBuffer('%"');
  for (final byte in utf8.encode(value)) {
    if (byte == 0x25 || byte == _dquote || byte < 0x20 || byte >= 0x7f) {
      output
        ..write('%')
        ..write(digits[byte >> 4])
        ..write(digits[byte & 0xf]);
    } else {
      output.writeCharCode(byte);
    }
  }
  output.write('"');
  return output.toString();
}
