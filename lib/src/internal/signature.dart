// HTTP Message Signatures (RFC 9421) with the `ml-dsa-87` algorithm of
// https://c2sp.org/httpsig-pq@v1.0.1.

import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';

import '../errors.dart';
import '../keys.dart';
import '../message.dart';
import 'bytes.dart';
import 'structured_fields.dart';

/// Value of the `alg` signature parameter, from the IANA registry "HTTP
/// Signature Algorithms".
const String signatureAlgorithm = 'ml-dsa-87';

/// Value of the `tag` signature parameter (RFC 9421, section 2.3). It
/// names this wire format and its version, and it is how a verifier finds
/// the signature of this package among others.
const String signatureTag = 'http_pq/0.1';

/// Label of the signature in the `Signature-Input` and `Signature` fields.
/// Verifiers do not rely on it (RFC 9421, section 7.2.5).
const String signatureLabel = 'pq';

/// Length of an ML-DSA-87 signature in bytes.
const int signatureLength = MlDsa87.signatureLength;

/// Fields that this package or the HTTP stack writes. An application
/// cannot set them on a message it asks to protect.
const Set<String> reservedHeaders = {
  'signature',
  'signature-input',
  'content-digest',
  'content-length',
  'http-pq-encapsulation',
  'host',
  'connection',
  'transfer-encoding',
};

/// The target URI of [uri] as it enters the signature base
/// (RFC 9421, section 2.2.2).
///
/// The scheme and the host are lowercase and a default port is left out,
/// which `Uri` does when it parses (RFC 9110, section 4.2.3). An empty
/// path is written as "/". The fragment is not part of a target URI.
String targetUriOf(Uri uri) =>
    '${uri.scheme}://${uri.authority}${_pathOf(uri)}'
    '${uri.hasQuery ? '?${uri.query}' : ''}';

String _pathOf(Uri uri) => uri.path.isEmpty ? '/' : uri.path;

bool _isFieldName(String name) {
  if (name.isEmpty) return false;
  for (var i = 0; i < name.length; i++) {
    final c = name.codeUnitAt(i);
    final ok =
        (c >= 0x61 && c <= 0x7a) ||
        (c >= 0x30 && c <= 0x39) ||
        c == 0x21 ||
        (c >= 0x23 && c <= 0x27) ||
        c == 0x2a ||
        c == 0x2b ||
        c == 0x2d ||
        c == 0x2e ||
        c == 0x5e ||
        c == 0x5f ||
        c == 0x60 ||
        c == 0x7c ||
        c == 0x7e;
    if (!ok) return false;
  }
  return true;
}

/// Whether [name] is a field name in the lowercase form that RFC 9421,
/// section 2.1 requires of a component name.
bool isLowercaseFieldName(String name) => _isFieldName(name);

/// Whether [value] can be a field value in a signed message: visible
/// ASCII, spaces and tabs.
bool isSignableFieldValue(String value) {
  for (var i = 0; i < value.length; i++) {
    final c = value.codeUnitAt(i);
    if (c != 0x09 && (c < 0x20 || c > 0x7e)) return false;
  }
  return true;
}

/// Whether [method] is an HTTP method: a token (RFC 9110, section 9.1).
bool isMethod(String method) => _isFieldName(method.toLowerCase());

/// A component identifier without parameters.
SfItem component(String name) => SfItem(SfString(name));

/// A component identifier with the `req` flag (RFC 9421, section 2.4).
SfItem requestComponent(String name) =>
    SfItem(SfString(name), const {'req': SfBoolean(true)});

/// The identifier of one member of the `Signature-Input` field of the
/// request (RFC 9421, sections 2.1.2 and 2.4). Covering it binds a
/// response to the nonce and the time of one request (section 7.3.7).
SfItem requestSignatureInputComponent(String label) => SfItem(
  const SfString('signature-input'),
  {'req': const SfBoolean(true), 'key': SfString(label)},
);

/// An identifier in a form where the order of the parameters does not
/// matter, for the equality check of RFC 9421, section 2.
String _identity(SfItem identifier) {
  final parameters =
      identifier.parameters.entries
          .map((e) => '${e.key}=${serializeSfBareItem(e.value)}')
          .toList()
        ..sort();
  return '${(identifier.value as SfString).value};${parameters.join(';')}';
}

/// Whether [a] and [b] are the same component identifier.
bool sameComponent(SfItem a, SfItem b) =>
    a.value is SfString && b.value is SfString && _identity(a) == _identity(b);

/// Whether the covered components [covered] include [identifier].
bool covers(List<SfItem> covered, SfItem identifier) =>
    covered.any((candidate) => sameComponent(candidate, identifier));

/// Creates the signature base of RFC 9421, section 2.5.
///
/// The target message is [response] if given and [request] otherwise. A
/// response is signed with its [request] at hand, for the components that
/// carry the `req` flag.
///
/// Supported components: the fields of the message, with no parameter or
/// with `key` (section 2.1.2), and the derived components `@method`,
/// `@target-uri`, `@authority`, `@scheme`, `@request-target`, `@path`,
/// `@query` and `@status`. The parameters `sf`, `bs` and `tr` and the
/// component `@query-param` are not supported.
///
/// Returns `null` where the RFC says to produce an error: a component that
/// is unknown, unsupported, repeated or absent from the message, or a
/// value that is not ASCII. Never throws.
String? createSignatureBase(
  SfInnerList signatureParameters, {
  required PqRequest request,
  PqResponse? response,
}) {
  final output = StringBuffer();
  final seen = <String>{};
  for (final identifier in signatureParameters.items) {
    final nameItem = identifier.value;
    if (nameItem is! SfString) return null;
    final name = nameItem.value;
    // Step 2.1: an identifier occurs once.
    if (!seen.add(_identity(identifier))) return null;

    var fromRequest = response == null;
    String? dictionaryKey;
    for (final MapEntry(key: parameter, :value)
        in identifier.parameters.entries) {
      switch (parameter) {
        case 'req':
          // Only a response can refer to its request.
          if (response == null) return null;
          if (value case SfBoolean(value: true)) {
            fromRequest = true;
          } else {
            return null;
          }
        case 'key':
          if (value is! SfString) return null;
          dictionaryKey = value.value;
        default:
          return null;
      }
    }

    final String value;
    if (name.startsWith('@')) {
      if (dictionaryKey != null) return null;
      if (name == '@status') {
        if (response == null || fromRequest) return null;
        final status = response.statusCode;
        if (status < 100 || status > 999) return null;
        value = '$status';
      } else {
        if (!fromRequest) return null;
        final uri = request.uri;
        final derived = switch (name) {
          '@method' => request.method,
          '@target-uri' => targetUriOf(uri),
          '@authority' => uri.authority,
          '@scheme' => uri.scheme,
          '@request-target' =>
            '${_pathOf(uri)}${uri.hasQuery ? '?${uri.query}' : ''}',
          '@path' => _pathOf(uri),
          '@query' => '?${uri.query}',
          _ => null,
        };
        if (derived == null) return null;
        value = derived;
      }
    } else {
      if (!_isFieldName(name)) return null;
      final headers = fromRequest ? request.headers : response!.headers;
      final field = headers[name];
      if (field == null) return null;
      if (dictionaryKey == null) {
        value = field;
      } else {
        final member = parseSfDictionary(field)?[dictionaryKey];
        if (member == null) return null;
        value = serializeSfMember(member);
      }
    }
    // A component value has no line break (RFC 9421, section 2).
    if (value.contains('\n') || value.contains('\r')) return null;

    output
      ..write(serializeSfMember(identifier))
      ..write(': ')
      ..write(value)
      ..write('\n');
  }
  output
    ..write('"@signature-params": ')
    ..write(serializeSfMember(signatureParameters));
  final base = output.toString();
  // Step 4: the signature base is ASCII.
  return isAscii(base) ? base : null;
}

/// A signature of this wire format, as found in the fields of a message.
final class ParsedSignature {
  ParsedSignature._({
    required this.label,
    required this.parameters,
    required this.signature,
    required this.created,
    required this.expires,
    required this.keyId,
    required this.nonce,
  });

  /// The label under which the signature travels.
  final String label;

  /// The covered components and the signature parameters, as they are
  /// written after `@signature-params` in the signature base.
  final SfInnerList parameters;

  /// The signature value.
  final Uint8List signature;

  /// The `created` parameter, in seconds since the epoch.
  final int created;

  /// The `expires` parameter, in seconds since the epoch.
  final int expires;

  /// The `keyid` parameter.
  final String keyId;

  /// The `nonce` parameter, or `null` if there is none.
  final String? nonce;

  /// The covered components.
  List<SfItem> get covered => parameters.items;

  /// The names of the fields of the target message that the signature
  /// covers as they are, with no parameter.
  Iterable<String> get coveredFields sync* {
    for (final identifier in covered) {
      if (identifier.parameters.isNotEmpty) continue;
      if (identifier.value case SfString(value: final name)) {
        if (!name.startsWith('@')) yield name;
      }
    }
  }
}

/// Finds the signature of this wire format in [headers] and reads its
/// parameters (RFC 9421, section 3.2, steps 1 to 4 and 6).
///
/// The signature is the one whose `tag` parameter is [signatureTag]. Other
/// signatures on the message are ignored.
///
/// Throws [PqException] if there is none, more than one, or one that lacks
/// what the wire format requires.
ParsedSignature parseSignature(Map<String, String> headers) {
  final inputField = headers['signature-input'];
  final signatureField = headers['signature'];
  if (inputField == null || signatureField == null) {
    throw const PqException(
      PqFailure.missingSignature,
      'The message has no Signature and Signature-Input fields.',
    );
  }
  final inputs = parseSfDictionary(inputField);
  final signatures = parseSfDictionary(signatureField);
  if (inputs == null || signatures == null) {
    throw const PqException(
      PqFailure.malformedMessage,
      'The Signature or Signature-Input field is not a valid Dictionary.',
    );
  }

  String? label;
  SfInnerList? parameters;
  for (final MapEntry(:key, value: member) in inputs.entries) {
    if (member is! SfInnerList) continue;
    if (member.parameters['tag'] case SfString(value: signatureTag)) {
      if (label != null) {
        throw const PqException(
          PqFailure.malformedMessage,
          'More than one signature carries the tag of this wire format.',
        );
      }
      label = key;
      parameters = member;
    }
  }
  if (label == null || parameters == null) {
    throw const PqException(
      PqFailure.missingSignature,
      'No signature carries the tag "$signatureTag".',
    );
  }

  final value = signatures[label];
  if (value is! SfItem || value.value is! SfBytes) {
    throw const PqException(
      PqFailure.malformedMessage,
      'The Signature field has no Byte Sequence under the label of the '
      'Signature-Input field.',
    );
  }

  final named = parameters.parameters;
  // The algorithm is fixed by this wire format. A signature that names
  // another one is rejected (RFC 9421, section 3.2, step 6.5).
  final algorithm = named['alg'];
  if (algorithm != null &&
      !(algorithm is SfString && algorithm.value == signatureAlgorithm)) {
    throw const PqException(
      PqFailure.invalidSignature,
      'The signature names an algorithm other than "$signatureAlgorithm".',
    );
  }
  final created = named['created'];
  final expires = named['expires'];
  final keyId = named['keyid'];
  final nonce = named['nonce'];
  if (created is! SfInteger ||
      expires is! SfInteger ||
      keyId is! SfString ||
      (nonce != null && nonce is! SfString)) {
    throw const PqException(
      PqFailure.malformedMessage,
      'The signature lacks the created, expires or keyid parameter, or '
      'one of its parameters has the wrong type.',
    );
  }

  return ParsedSignature._(
    label: label,
    parameters: parameters,
    signature: (value.value as SfBytes).value,
    created: created.value,
    expires: expires.value,
    keyId: keyId.value,
    nonce: (nonce as SfString?)?.value,
  );
}

/// Checks that [signature] covers every identifier of [required].
///
/// Throws [PqException] with [PqFailure.insufficientCoverage] otherwise.
void requireCoverage(ParsedSignature signature, List<SfItem> required) {
  for (final identifier in required) {
    if (!covers(signature.covered, identifier)) {
      throw PqException(
        PqFailure.insufficientCoverage,
        'The signature does not cover ${serializeSfMember(identifier)}.',
      );
    }
  }
}

/// Checks the time window of [signature] at the time [now], in seconds
/// since the epoch.
///
/// The signature must have been created no later than [clockSkew] from
/// now, must not have expired more than [clockSkew] ago, and must not be
/// valid for longer than [maxValidity], if that is given.
///
/// Throws [PqException] with [PqFailure.outsideTimeWindow] otherwise.
void requireTimeWindow(
  ParsedSignature signature, {
  required int now,
  required Duration clockSkew,
  Duration? maxValidity,
}) {
  final skew = clockSkew.inSeconds;
  final String? problem;
  if (signature.expires <= signature.created) {
    problem = 'The signature expires before it was created.';
  } else if (maxValidity != null &&
      signature.expires - signature.created > maxValidity.inSeconds) {
    problem = 'The signature is valid for longer than this verifier allows.';
  } else if (signature.created > now + skew) {
    problem = 'The signature was created in the future.';
  } else if (signature.expires <= now - skew) {
    problem = 'The signature has expired.';
  } else {
    problem = null;
  }
  if (problem != null) {
    throw PqException(PqFailure.outsideTimeWindow, problem);
  }
}

/// Recreates the signature base and applies `HTTP_VERIFY` of the
/// `ml-dsa-87` algorithm (RFC 9421, section 3.2, steps 7 and 8).
///
/// Throws [PqException] if a covered component cannot be resolved or the
/// signature does not verify under [publicKey].
void verifySignature(
  ParsedSignature signature,
  Uint8List publicKey, {
  required PqRequest request,
  PqResponse? response,
}) {
  final base = createSignatureBase(
    signature.parameters,
    request: request,
    response: response,
  );
  if (base == null) {
    throw const PqException(
      PqFailure.malformedMessage,
      'A component the signature covers is missing from the message or '
      'is not supported.',
    );
  }
  // HTTP_VERIFY returns false for a signature of the wrong length. The
  // context of ML-DSA is empty.
  if (signature.signature.length != signatureLength ||
      !MlDsa87.verify(publicKey, asciiBytes(base), signature.signature)) {
    throw const PqException(
      PqFailure.invalidSignature,
      'The signature does not verify.',
    );
  }
}

/// Signs a message and returns the values of its `Signature-Input` and
/// `Signature` fields (RFC 9421, sections 3.1, 4.1 and 4.2).
///
/// [parameters] holds the covered components and the signature parameters.
///
/// Throws [ArgumentError] if a covered component cannot be resolved, which
/// means that the caller handed in a message that cannot be signed.
(String signatureInput, String signature) signMessage(
  SfInnerList parameters,
  PqSigningKey key, {
  required PqRequest request,
  PqResponse? response,
}) {
  final base = createSignatureBase(
    parameters,
    request: request,
    response: response,
  );
  if (base == null) {
    throw ArgumentError(
      'The message cannot be signed: a header value or the address is '
      'not ASCII, or a component is missing.',
    );
  }
  final signature = signWithKey(key, asciiBytes(base));
  return (
    serializeSfDictionary({signatureLabel: parameters}),
    serializeSfDictionary({signatureLabel: SfItem(SfBytes(signature))}),
  );
}
