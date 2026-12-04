// The Content-Digest field of RFC 9530 with SHA-512.

import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/src/internal/digest.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';

void main() {
  // RFC 9530, section 2 and appendix B: the content is the JSON object
  // {"hello": "world"} followed by an LF.
  final content = utf8Bytes('{"hello": "world"}\n');
  const sha512 =
      'sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCsyRZO'
      'tw8MjkM7iw7yZ/WkppmM44T3qg==:';
  const both = 'sha-256=:d435Qo+nKZ+gLcUHn7GQtQ72hiBVAgqoLsZnZPiTGPk=:,$sha512';

  test('gives the sha-512 digest of the example of RFC 9530', () {
    expect(digestAlgorithm, 'sha-512');
    expect(contentDigestOf(content), sha512);
  });

  test('gives a digest for empty content', () {
    expect(
      contentDigestOf(Uint8List(0)),
      'sha-512=:z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHf'
      'uwvY7kxvUdBeoGlODJ6+SfaPg==:',
    );
  });

  test('accepts the examples of RFC 9530', () {
    verifyContentDigest(sha512, content);
    // Digests of other algorithms are ignored.
    verifyContentDigest(both, content);
    verifyContentDigest('sha-512=:AAAA:, $sha512', content);
  });

  test('rejects content that does not match', () {
    final mismatch = rejectsWith(PqFailure.digestMismatch);
    expect(
      () => verifyContentDigest(sha512, utf8Bytes('{"hello": "world"}')),
      mismatch,
    );
    expect(() => verifyContentDigest(sha512, Uint8List(0)), mismatch);
    // A later member replaces an earlier one with the same key.
    expect(
      () => verifyContentDigest('$sha512, sha-512=:AAAA:', content),
      mismatch,
    );
  });

  test('rejects a field that is absent, malformed or of another kind', () {
    final mismatch = rejectsWith(PqFailure.digestMismatch);
    for (final field in [
      null,
      '',
      'sha-256=:d435Qo+nKZ+gLcUHn7GQtQ72hiBVAgqoLsZnZPiTGPk=:',
      'sha-512',
      'sha-512=3',
      'sha-512="YMAam51Jz"',
      'sha-512=(:AAAA:)',
      'sha-512=:YMAam51Jz',
      'SHA-512${sha512.substring(7)}',
      sha512.substring(0, sha512.length - 4),
    ]) {
      expect(
        () => verifyContentDigest(field, content),
        mismatch,
        reason: '$field',
      );
    }
  });
}
