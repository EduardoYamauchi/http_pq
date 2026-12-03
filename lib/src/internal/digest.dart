// The Content-Digest field (RFC 9530, section 2) with SHA-512.

import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';

import '../errors.dart';
import 'bytes.dart';
import 'structured_fields.dart';

/// Key of SHA-512 in the IANA registry "Hash Algorithms for HTTP Digest
/// Fields".
const String digestAlgorithm = 'sha-512';

/// The value of the `Content-Digest` field for [content].
///
/// A message without content gets the digest of the empty string, which
/// lets the recipient detect content that was added (RFC 9530,
/// section 6.3).
String contentDigestOf(Uint8List content) => serializeSfDictionary({
  digestAlgorithm: SfItem(SfBytes(Sha512.hash(content))),
});

/// Checks [content] against the `sha-512` member of the `Content-Digest`
/// field value [field].
///
/// Digests of other algorithms in the field are ignored, as RFC 9530,
/// section 2 allows.
///
/// Throws [PqException] with [PqFailure.digestMismatch] if the field is
/// absent or malformed, has no `sha-512` member, or does not match.
void verifyContentDigest(String? field, Uint8List content) {
  final member = field == null
      ? null
      : parseSfDictionary(field)?[digestAlgorithm];
  if (member is SfItem) {
    final value = member.value;
    if (value is SfBytes &&
        constantTimeEquals(value.value, Sha512.hash(content))) {
      return;
    }
  }
  throw const PqException(
    PqFailure.digestMismatch,
    'The content does not match a sha-512 Content-Digest.',
  );
}
