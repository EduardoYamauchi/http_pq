// Sealing of request and response content. The tests build and take apart
// the messages a second time, step by step as doc/PROTOCOL.md describes
// them, from the HPKE and HKDF functions alone. That checks the code
// against the written format and not only against itself.

import 'dart:typed_data';

import 'package:http_pq/src/internal/bytes.dart';
import 'package:http_pq/src/internal/hkdf.dart';
import 'package:http_pq/src/internal/hpke.dart';
import 'package:http_pq/src/internal/sealing.dart';
import 'package:http_pq/src/keys.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';

/// The header of an Encapsulated Request for the key identifier [keyId].
Uint8List headerFor(int keyId) =>
    Uint8List.fromList([keyId, 0x00, 0x42, 0x00, 0x02, 0x00, 0x02]);

/// The HPKE `info` as the protocol document gives it.
Uint8List infoFor(Uint8List header, Uint8List signerPublicKey) => concatBytes([
  asciiBytes('http_pq/0.1 request'),
  [0],
  header,
  signerPublicKey,
]);

/// The key and the nonce of a response, as the protocol document derives
/// them from the HPKE context of the request.
(Uint8List key, Uint8List nonce) responseKeysFor(
  HpkeContext context,
  Uint8List enc,
  Uint8List responseNonce,
) {
  final secret = context.export(asciiBytes('http_pq/0.1 response'), 32);
  final prk = hkdfExtract(concatBytes([enc, responseNonce]), secret);
  return (
    hkdfExpand(prk, asciiBytes('key'), 32),
    hkdfExpand(prk, asciiBytes('nonce'), 12),
  );
}

void main() {
  final signer = clientKey.publicKey;
  final decapsulationKey = decapsulationKeyOf(sealingKey);
  Uint8List? keyFor(int id) => id == 0 ? decapsulationKey : null;

  (Uint8List, ResponseKeys) seal(String mediaType, String content) =>
      sealRequest(
        keyId: 0,
        recipientPublicKey: sealingKey.publicKey,
        signerPublicKey: signer,
        content: SealedContent(mediaType, utf8Bytes(content)),
      );

  (OpenRequestStatus, SealedContent?, ResponseKeys?) open(
    Uint8List message, {
    Uint8List? signerPublicKey,
  }) => openRequest(
    encapsulatedRequest: message,
    decapsulationKeyFor: keyFor,
    signerPublicKey: signerPublicKey ?? signer,
  );

  group('a sealed request', () {
    test('opens to the content and its media type', () {
      final (message, _) = seal('application/json', '{"item":42}');
      final (status, content, keys) = open(message);
      expect(status, OpenRequestStatus.opened);
      expect(content!.mediaType, 'application/json');
      expect(content.content, utf8Bytes('{"item":42}'));
      expect(keys, isNotNull);
    });

    test('has the documented layout', () {
      const mediaType = 'text/plain';
      const text = 'hello';
      final (message, _) = seal(mediaType, text);
      expect(message.sublist(0, 7), headerFor(0));
      expect(
        message,
        hasLength(7 + 1568 + 2 + mediaType.length + text.length + 16),
      );
      expect(minEncapsulatedRequestLength, 7 + 1568 + 16);

      // Opened with HPKE alone.
      final context = hpkeSetupBaseRecipient(
        message.sublist(7, 7 + 1568),
        decapsulationKey,
        infoFor(headerFor(0), signer),
      );
      final plaintext = context.open(Uint8List(0), message.sublist(7 + 1568));
      expect(plaintext, [0, mediaType.length, ...utf8Bytes('$mediaType$text')]);
    });

    test('built by hand from the document opens', () {
      final header = headerFor(0);
      final (enc, context) = hpkeSetupBaseSender(
        sealingKey.publicKey,
        infoFor(header, signer),
      );
      final ciphertext = context.seal(
        Uint8List(0),
        Uint8List.fromList([0, 3, ...utf8Bytes('a/bcontent')]),
      );
      final (status, content, _) = open(concatBytes([header, enc, ciphertext]));
      expect(status, OpenRequestStatus.opened);
      expect(content!.mediaType, 'a/b');
      expect(content.content, utf8Bytes('content'));
    });

    test('can hold empty content and no media type', () {
      final (message, _) = seal('', '');
      expect(message, hasLength(minEncapsulatedRequestLength + 2));
      final (status, content, _) = open(message);
      expect(status, OpenRequestStatus.opened);
      expect(content!.mediaType, isEmpty);
      expect(content.content, isEmpty);
    });

    test('is different every time', () {
      final (first, _) = seal('text/plain', 'same');
      final (second, _) = seal('text/plain', 'same');
      expect(first, isNot(second));
      expect(first.sublist(7, 7 + 1568), isNot(second.sublist(7, 7 + 1568)));
    });

    test('carries the key identifier it is given', () {
      final (message, _) = sealRequest(
        keyId: 255,
        recipientPublicKey: sealingKey.publicKey,
        signerPublicKey: signer,
        content: SealedContent('', Uint8List(0)),
      );
      expect(message[0], 255);
      expect(open(message).$1, OpenRequestStatus.unknownKey);
      final (status, _, _) = openRequest(
        encapsulatedRequest: message,
        decapsulationKeyFor: (id) => id == 255 ? decapsulationKey : null,
        signerPublicKey: signer,
      );
      expect(status, OpenRequestStatus.opened);
    });

    test('does not open for another signer', () {
      final (message, _) = seal('text/plain', 'for client-1');
      final (status, content, keys) = open(
        message,
        signerPublicKey: secondClientKey.publicKey,
      );
      expect(status, OpenRequestStatus.failed);
      expect(content, isNull);
      expect(keys, isNull);
    });

    test('does not open with another sealing key', () {
      final (message, _) = seal('text/plain', 'x');
      final (status, _, _) = openRequest(
        encapsulatedRequest: message,
        decapsulationKeyFor: (_) => decapsulationKeyOf(otherSealingKey),
        signerPublicKey: signer,
      );
      expect(status, OpenRequestStatus.failed);
    });

    test('does not open when any byte is changed', () {
      final (message, _) = seal('text/plain', 'hello');
      for (final index in [
        0, 1, 2, 3, 4, 5, 6, // the header
        7, 800, 1574, // the encapsulated key
        1575, 1580, message.length - 17, // the ciphertext
        message.length - 16, message.length - 1, // the tag
      ]) {
        final damaged = Uint8List.fromList(message)..[index] ^= 0x04;
        expect(
          open(damaged).$1,
          isNot(OpenRequestStatus.opened),
          reason: 'byte $index',
        );
      }
    });

    test('is malformed when it is short or names another suite', () {
      final (message, _) = seal('', '');
      expect(open(Uint8List(0)).$1, OpenRequestStatus.malformed);
      expect(
        open(message.sublist(0, minEncapsulatedRequestLength - 1)).$1,
        OpenRequestStatus.malformed,
      );
      for (final index in [1, 2, 3, 4, 5, 6]) {
        final other = Uint8List.fromList(message)..[index] ^= 1;
        expect(open(other).$1, OpenRequestStatus.malformed);
      }
      // Truncated, but still long enough to try.
      expect(
        open(message.sublist(0, message.length - 1)).$1,
        OpenRequestStatus.failed,
      );
    });

    test('fails when the plaintext is malformed', () {
      final header = headerFor(0);
      for (final plaintext in <List<int>>[
        [],
        [0],
        [0, 1],
        [0, 5, 0x61, 0x62],
        [0xff, 0xff, 0x61],
        // A media type with a byte outside printable ASCII.
        [0, 1, 0x0a],
        [0, 2, 0x61, 0xe9],
        [0, 1, 0x7f],
      ]) {
        final (enc, context) = hpkeSetupBaseSender(
          sealingKey.publicKey,
          infoFor(header, signer),
        );
        final message = concatBytes([
          header,
          enc,
          context.seal(Uint8List(0), Uint8List.fromList(plaintext)),
        ]);
        expect(
          open(message).$1,
          OpenRequestStatus.failed,
          reason: '$plaintext',
        );
      }
    });

    test('refuses arguments that cannot be sealed', () {
      SealedContent content(String mediaType) =>
          SealedContent(mediaType, Uint8List(0));
      void sealWith({int keyId = 0, String mediaType = ''}) => sealRequest(
        keyId: keyId,
        recipientPublicKey: sealingKey.publicKey,
        signerPublicKey: signer,
        content: content(mediaType),
      );
      expect(() => sealWith(keyId: -1), throwsArgumentError);
      expect(() => sealWith(keyId: 256), throwsArgumentError);
      expect(() => sealWith(mediaType: 'text/caf\u00e9'), throwsArgumentError);
      expect(() => sealWith(mediaType: 'a\nb'), throwsArgumentError);
      expect(() => sealWith(mediaType: 'a' * 65536), throwsArgumentError);
      sealWith(mediaType: 'a' * 65535);
      sealWith(mediaType: 'text/plain; charset="utf-8"\t');
      expect(isSealableMediaType(''), isTrue);
      expect(isSealableMediaType('a' * 65535), isTrue);
      expect(isSealableMediaType('a' * 65536), isFalse);
      expect(isSealableMediaType('\u007f'), isFalse);
    });

    test('keeps a media type of the greatest length', () {
      final mediaType = 'a' * 65535;
      final (message, _) = seal(mediaType, 'x');
      final (_, content, _) = open(message);
      expect(content!.mediaType, mediaType);
      expect(content.content, utf8Bytes('x'));
    });
  });

  group('a sealed response', () {
    late Uint8List request;
    late ResponseKeys clientKeys;
    late ResponseKeys serverKeys;

    setUp(() {
      final (message, keys) = seal('text/plain', 'request');
      request = message;
      clientKeys = keys;
      serverKeys = open(message).$3!;
    });

    test('opens with the keys of its request', () {
      final sealed = sealResponse(
        serverKeys,
        SealedContent('application/json', utf8Bytes('{"ok":true}')),
      );
      final content = openResponse(clientKeys, sealed)!;
      expect(content.mediaType, 'application/json');
      expect(content.content, utf8Bytes('{"ok":true}'));
      // The keys are the same on both sides.
      expect(openResponse(serverKeys, sealed), isNotNull);
    });

    test('has the documented layout', () {
      const mediaType = 'text/plain';
      const text = 'hello';
      final sealed = sealResponse(
        serverKeys,
        SealedContent(mediaType, utf8Bytes(text)),
      );
      expect(sealed, hasLength(32 + 2 + mediaType.length + text.length + 16));

      // Opened with HPKE and HKDF alone.
      final enc = request.sublist(7, 7 + 1568);
      final context = hpkeSetupBaseRecipient(
        enc,
        decapsulationKey,
        infoFor(headerFor(0), signer),
      );
      final (key, nonce) = responseKeysFor(context, enc, sealed.sublist(0, 32));
      expect(key, hasLength(32));
      expect(nonce, hasLength(12));
      expect(aeadOpen(key, nonce, sealed.sublist(32)), [
        0,
        mediaType.length,
        ...utf8Bytes('$mediaType$text'),
      ]);
    });

    test('built by hand from the document opens', () {
      final enc = request.sublist(7, 7 + 1568);
      final context = hpkeSetupBaseRecipient(
        enc,
        decapsulationKey,
        infoFor(headerFor(0), signer),
      );
      final responseNonce = Uint8List.fromList(List.generate(32, (i) => i));
      final (key, nonce) = responseKeysFor(context, enc, responseNonce);
      Uint8List sealed(List<int> plaintext) => concatBytes([
        responseNonce,
        aeadSeal(key, nonce, Uint8List.fromList(plaintext)),
      ]);

      final content = openResponse(
        clientKeys,
        sealed([0, 3, ...utf8Bytes('a/bcontent')]),
      )!;
      expect(content.mediaType, 'a/b');
      expect(content.content, utf8Bytes('content'));

      // A plaintext that is malformed does not open.
      for (final plaintext in <List<int>>[
        [],
        [0],
        [0, 2, 0x61],
        [0, 1, 0x00],
      ]) {
        expect(openResponse(clientKeys, sealed(plaintext)), isNull);
      }
    });

    test('is different every time', () {
      final content = SealedContent('', utf8Bytes('same'));
      final first = sealResponse(serverKeys, content);
      final second = sealResponse(serverKeys, content);
      expect(first.sublist(0, 32), isNot(second.sublist(0, 32)));
      expect(first.sublist(32), isNot(second.sublist(32)));
      expect(openResponse(clientKeys, first), isNotNull);
      expect(openResponse(clientKeys, second), isNotNull);
    });

    test('does not open with the keys of another request', () {
      final (_, otherKeys) = seal('text/plain', 'request');
      final sealed = sealResponse(serverKeys, SealedContent('', Uint8List(1)));
      expect(openResponse(otherKeys, sealed), isNull);
    });

    test('does not open when it is short or changed', () {
      final sealed = sealResponse(
        serverKeys,
        SealedContent('text/plain', utf8Bytes('hello')),
      );
      expect(openResponse(clientKeys, Uint8List(0)), isNull);
      expect(openResponse(clientKeys, Uint8List(47)), isNull);
      expect(openResponse(clientKeys, Uint8List(48)), isNull);
      expect(
        openResponse(clientKeys, sealed.sublist(0, sealed.length - 1)),
        isNull,
      );
      for (final index in [0, 31, 32, 40, sealed.length - 1]) {
        final damaged = Uint8List.fromList(sealed)..[index] ^= 0x80;
        expect(
          openResponse(clientKeys, damaged),
          isNull,
          reason: 'byte $index',
        );
      }
    });

    test('refuses a media type that cannot be sealed', () {
      expect(
        () => sealResponse(serverKeys, SealedContent('\u00e9', Uint8List(0))),
        throwsArgumentError,
      );
    });
  });
}
