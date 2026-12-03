import 'dart:typed_data';

/// Removes spaces and tabs around a field value (RFC 9110, section 5.5).
String _trim(String value) {
  var start = 0;
  var end = value.length;
  bool isBlank(int unit) => unit == 0x20 || unit == 0x09;
  while (start < end && isBlank(value.codeUnitAt(start))) {
    start++;
  }
  while (end > start && isBlank(value.codeUnitAt(end - 1))) {
    end--;
  }
  return value.substring(start, end);
}

/// Lowercases the names and trims the values of [headers]. Names that
/// differ only in case are combined with a comma and a space, the way
/// RFC 9110, section 5.2 combines repeated fields.
Map<String, String> _normalizeHeaders(Map<String, String>? headers) {
  final normalized = <String, String>{};
  headers?.forEach((name, value) {
    final key = name.toLowerCase();
    final trimmed = _trim(value);
    final existing = normalized[key];
    normalized[key] = existing == null ? trimmed : '$existing, $trimmed';
  });
  return Map.unmodifiable(normalized);
}

/// An HTTP request as plain data: method, address, header fields and
/// content.
///
/// The same type describes a request before protection, on the wire and
/// after it was verified and opened.
final class PqRequest {
  /// Creates a request.
  ///
  /// The names of [headers] are lowercased and the values are trimmed. A
  /// field that occurs more than once is given as one value, joined with
  /// a comma and a space. An absent [body] is the empty content.
  PqRequest(
    this.method,
    this.uri, {
    Map<String, String>? headers,
    Uint8List? body,
  }) : headers = _normalizeHeaders(headers),
       body = body ?? Uint8List(0);

  /// The request method, for example `GET`. It is case sensitive.
  final String method;

  /// The absolute address of the request, with scheme and host.
  final Uri uri;

  /// The header fields, by lowercase name. The map cannot be modified.
  final Map<String, String> headers;

  /// The content. Empty when the request has none.
  final Uint8List body;
}

/// An HTTP response as plain data: status code, header fields and content.
///
/// The same type describes a response before protection, on the wire and
/// after it was verified and opened.
final class PqResponse {
  /// Creates a response.
  ///
  /// The names of [headers] are lowercased and the values are trimmed. A
  /// field that occurs more than once is given as one value, joined with
  /// a comma and a space. An absent [body] is the empty content.
  PqResponse(this.statusCode, {Map<String, String>? headers, Uint8List? body})
    : headers = _normalizeHeaders(headers),
      body = body ?? Uint8List(0);

  /// The status code, for example 200.
  final int statusCode;

  /// The header fields, by lowercase name. The map cannot be modified.
  final Map<String, String> headers;

  /// The content. Empty when the response has none.
  final Uint8List body;
}
