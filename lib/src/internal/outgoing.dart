// Checks and helpers shared by the two sides when they protect a message.

import '../message.dart';
import 'bytes.dart';
import 'signature.dart';

/// The current time of [clock] in whole seconds since the epoch.
int secondsSinceEpoch(DateTime Function() clock) =>
    clock().millisecondsSinceEpoch ~/ 1000;

/// Checks a key identifier, which travels as a Structured Field String.
///
/// Throws [ArgumentError] if [keyId] is empty or has a character outside
/// printable ASCII.
void checkKeyId(String keyId) {
  if (keyId.isEmpty || !isAscii(keyId) || !isSignableFieldValue(keyId)) {
    throw ArgumentError.value(
      keyId,
      'keyId',
      'Must be a non-empty string of printable ASCII characters',
    );
  }
  if (keyId.contains('\t')) {
    throw ArgumentError.value(keyId, 'keyId', 'Must not contain a tab');
  }
}

/// Checks the header fields an application hands in for protection.
///
/// Throws [ArgumentError] for a name that is not a field name, a name this
/// package or the HTTP stack writes itself, or a value that is not visible
/// ASCII with spaces and tabs.
void checkOutgoingHeaders(Map<String, String> headers) {
  headers.forEach((name, value) {
    if (!isLowercaseFieldName(name)) {
      throw ArgumentError.value(name, 'headers', 'Not a header field name');
    }
    if (reservedHeaders.contains(name)) {
      throw ArgumentError.value(
        name,
        'headers',
        'This field is written by the package or by the HTTP stack',
      );
    }
    if (!isSignableFieldValue(value)) {
      throw ArgumentError.value(
        name,
        'headers',
        'The value of this field has a character outside printable ASCII',
      );
    }
  });
}

/// Checks the method and the address of a request to protect.
///
/// Throws [ArgumentError] if the method is not a token, or the address is
/// not an absolute `http` or `https` address without user information.
void checkOutgoingRequest(PqRequest request) {
  if (!isMethod(request.method)) {
    throw ArgumentError.value(request.method, 'method', 'Not a method');
  }
  final uri = request.uri;
  if ((uri.scheme != 'https' && uri.scheme != 'http') || uri.host.isEmpty) {
    throw ArgumentError.value(
      uri,
      'uri',
      'Must be an absolute http or https address',
    );
  }
  if (uri.userInfo.isNotEmpty) {
    throw ArgumentError.value(uri, 'uri', 'Must not carry user information');
  }
  checkOutgoingHeaders(request.headers);
}

/// The names of [headers] in the order they are listed in a signature.
List<String> sortedNames(Map<String, String> headers) =>
    headers.keys.toList()..sort();
