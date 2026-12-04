// Fuzz tests of everything that reads bytes or text from the network.
//
// Every test feeds damaged copies of valid inputs, and plain noise, to one
// reader and requires one of two reactions: a value, or the documented
// rejection (`null`, `false` or a PqException). Anything else, such as a
// RangeError or a FormatException, fails the test.
//
// The random numbers come from a fixed seed, so a failure can be replayed.
// `dart test -Dhttp_pq.fuzzScale=50 test/fuzz_test.dart` runs 50 times as
// many rounds.

import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/src/internal/base64.dart';
import 'package:http_pq/src/internal/digest.dart';
import 'package:http_pq/src/internal/sealing.dart';
import 'package:http_pq/src/internal/signature.dart';
import 'package:http_pq/src/internal/structured_fields.dart';
import 'package:http_pq/src/keys.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';
import 'support/fuzz.dart';

/// Thrown inside a fuzz round when a reader returns its "no" value.
final class _Refused implements Exception {
  const _Refused();
}

bool _isRefusal(Object error) => error is _Refused;

bool _isPqException(Object error) => error is PqException;

const List<String> _items = [
  '"a string with \\"quotes\\" and \\\\"',
  'token/with:chars*',
  ':AAECAwQFBgcICQ==:',
  '?1',
  '?0',
  '42',
  '-999999999999999',
  '-1.5',
  '123456789012.123',
  '@1659578233',
  '%"caf%c3%a9 f%c3%bc%c3%9fe"',
  '"a";b=1;c;d="e";f=:AA==:',
  '1;a;b=?0',
];

const List<String> _lists = [
  'a, b;x=1, ("c" d);y, 1.0',
  '(), (a b);x=?0, :AA==:',
  '"@method", "@target-uri";req, "signature-input";req;key="pq"',
  '1, 2, 3',
  '',
];

const List<String> _dictionaries = [
  'a=1, b, c=(x y);z, d=?0, e="f"',
  'sha-512=:z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwv'
      'Y7kxvUdBeoGlODJ6+SfaPg==:',
  'pq=("@method" "@target-uri" "content-digest" "content-type" "x-trace")'
      ';created=1796299200;expires=1796299260;nonce="AAAAAAAAAAAAAAAAAAAAAA"'
      ';keyid="client-1";alg="ml-dsa-87";tag="http_pq/0.1"',
  'pq=("@status" "content-digest" "@method";req "@target-uri";req '
      '"content-digest";req "signature-input";req;key="pq");created=1'
      ';expires=2;keyid="server-1";alg="ml-dsa-87";tag="http_pq/0.1"',
  'sig1=:AAAA:, sig2=:BBBB:;x=1',
  '',
];

/// A damaged copy of one of [corpus], or text made of noise.
String _fuzzedText(FuzzRandom random, List<String> corpus) {
  if (random.oneIn(6)) {
    return mutateText(
      random,
      String.fromCharCodes(random.bytes(random.below(24))),
    );
  }
  return mutateText(random, corpus[random.below(corpus.length)]);
}

void main() {
  group('Structured Fields', () {
    // A value that parses is serialized, and its canonical form must
    // parse again to the same canonical form.
    void roundTrip<T extends Object>(
      FuzzTally tally,
      String input,
      T? Function(String) parse,
      String Function(T) serialize,
    ) {
      final value = tally.run<T>(
        input,
        () => parse(input) ?? (throw const _Refused()),
        _isRefusal,
      );
      if (value == null) return;
      final canonical = serialize(value);
      final again = parse(canonical);
      expect(again, isNotNull, reason: describeFuzzInput(input));
      expect(
        serialize(again as T),
        canonical,
        reason: describeFuzzInput(input),
      );
    }

    fuzzTest(
      'parseSfItem',
      seed: 0x51f15eed,
      rounds: 6000,
      round: (random, tally) => roundTrip<SfItem>(
        tally,
        _fuzzedText(random, _items),
        parseSfItem,
        serializeSfMember,
      ),
      check: (tally) {
        expect(tally.accepted, greaterThan(200));
        expect(tally.rejected, greaterThan(200));
      },
    );

    fuzzTest(
      'parseSfList',
      seed: 0x2545f491,
      rounds: 6000,
      round: (random, tally) => roundTrip<List<SfMember>>(
        tally,
        _fuzzedText(random, _lists),
        parseSfList,
        serializeSfList,
      ),
      check: (tally) {
        expect(tally.accepted, greaterThan(200));
        expect(tally.rejected, greaterThan(200));
      },
    );

    fuzzTest(
      'parseSfDictionary',
      seed: 0x9e3779b9,
      rounds: 6000,
      round: (random, tally) => roundTrip<Map<String, SfMember>>(
        tally,
        _fuzzedText(random, _dictionaries),
        parseSfDictionary,
        serializeSfDictionary,
      ),
      check: (tally) {
        expect(tally.accepted, greaterThan(200));
        expect(tally.rejected, greaterThan(200));
      },
    );
  });

  group('Base64', () {
    fuzzTest(
      'base64DecodeLenient',
      seed: 0x7f4a7c15,
      rounds: 8000,
      round: (random, tally) {
        final valid = base64Encode(random.bytes(random.below(40)));
        final input = random.oneIn(5)
            ? String.fromCharCodes(random.bytes(random.below(30)))
            : mutateText(random, valid);
        final bytes = tally.run<Uint8List>(
          input,
          () => base64DecodeLenient(input) ?? (throw const _Refused()),
          _isRefusal,
        );
        if (bytes == null) return;
        // What decodes, decodes again to the same bytes from the strict
        // encoding.
        expect(base64DecodeLenient(base64Encode(bytes)), bytes);
      },
      check: (tally) {
        expect(tally.accepted, greaterThan(200));
        expect(tally.rejected, greaterThan(200));
      },
    );
  });

  group('signature fields', () {
    final wire = newClient().protect(jsonRequest()).request;
    final input = wire.headers['signature-input']!;
    final signature = wire.headers['signature']!;

    fuzzTest(
      'parseSignature',
      seed: 0x1b873593,
      rounds: 4000,
      round: (random, tally) {
        final headers = {
          'signature-input': random.oneIn(3)
              ? input
              : mutateText(random, input),
          'signature': random.oneIn(3)
              ? signature
              : mutateText(random, signature),
        };
        final parsed = tally.run<ParsedSignature>(
          '${headers['signature-input']}\n${headers['signature']}',
          () => parseSignature(headers),
          _isPqException,
        );
        if (parsed == null) return;
        // What parses can be used: none of these throws.
        parsed.coveredFields.toList();
        createSignatureBase(parsed.parameters, request: wire);
        try {
          requireTimeWindow(
            parsed,
            now: testTime.millisecondsSinceEpoch ~/ 1000,
            clockSkew: const Duration(seconds: 60),
            maxValidity: const Duration(minutes: 5),
          );
        } on PqException {
          // A rejection is fine.
        }
      },
      check: (tally) {
        expect(tally.accepted, greaterThan(100));
        expect(tally.rejected, greaterThan(100));
      },
    );

    fuzzTest(
      'createSignatureBase',
      seed: 0x85ebca6b,
      rounds: 6000,
      round: (random, tally) {
        const corpus = [
          '("@method" "@target-uri" "@authority" "@scheme" "@path" "@query" '
              '"@request-target" "content-digest" "content-type" "x-trace")'
              ';created=1;keyid="k"',
          '("signature-input";key="pq" "content-digest";key="sha-512" '
              '"@status" "@method";req "x-trace";req)',
          '("@query-param";name="id" "x-trace";sf "x-trace";bs "x-trace";tr)',
          '("@method" "x-trace")',
          '("@status" "content-digest" "@method";req "@target-uri";req)',
        ];
        // One round in four keeps the list as it is, so that both
        // outcomes are seen often.
        final text = random.oneIn(4)
            ? corpus[random.below(corpus.length)]
            : _fuzzedText(random, corpus);
        final list = parseSfList(text);
        if (list == null || list.isEmpty) return;
        final first = list.first;
        if (first is! SfInnerList) return;
        final response = random.oneIn(2)
            ? PqResponse(
                random.below(1200),
                headers: {
                  'content-digest': 'sha-512=:AAAA:',
                  'x-trace': random.oneIn(2) ? 'abc' : 'caf\u00e9',
                },
              )
            : null;
        tally.run<String>(
          text,
          () =>
              createSignatureBase(first, request: wire, response: response) ??
              (throw const _Refused()),
          _isRefusal,
        );
      },
      check: (tally) {
        expect(tally.accepted, greaterThan(200));
        expect(tally.rejected, greaterThan(400));
      },
    );

    fuzzTest(
      'verifyContentDigest',
      seed: 0xc2b2ae35,
      rounds: 4000,
      round: (random, tally) {
        final field = mutateText(random, wire.headers['content-digest']!);
        tally.run<Object>(field, () {
          verifyContentDigest(field, wire.body);
          return true;
        }, _isPqException);
      },
      check: (tally) => expect(tally.rejected, greaterThan(3000)),
    );
  });

  group('sealed content', () {
    final signer = clientKey.publicKey;
    final decapsulationKey = decapsulationKeyOf(sealingKey);
    final (message, clientKeys) = sealRequest(
      keyId: 0,
      recipientPublicKey: sealingKey.publicKey,
      signerPublicKey: signer,
      content: SealedContent('text/plain', utf8Bytes('fuzz me')),
    );
    final serverKeys = openRequest(
      encapsulatedRequest: message,
      decapsulationKeyFor: (_) => decapsulationKey,
      signerPublicKey: signer,
    ).$3!;
    final response = sealResponse(
      serverKeys,
      SealedContent('text/plain', utf8Bytes('fuzz me too')),
    );

    fuzzTest(
      'openRequest never opens a damaged message',
      seed: 0x27d4eb2f,
      rounds: 400,
      round: (random, tally) {
        // Aim at the header, at the end of the encapsulated key and at
        // the ciphertext in turn.
        final damaged = switch (random.below(3)) {
          0 => mutateBytes(random, message, focusLength: 8),
          1 => mutateBytes(random, message, focusStart: 1570, focusLength: 10),
          _ => mutateBytes(
            random,
            message,
            focusStart: message.length - 30,
            focusLength: 30,
          ),
        };
        final (status, content, keys) = openRequest(
          encapsulatedRequest: damaged,
          decapsulationKeyFor: (id) => id == 0 ? decapsulationKey : null,
          signerPublicKey: signer,
        );
        expect(
          status,
          isNot(OpenRequestStatus.opened),
          reason: describeFuzzInput(damaged),
        );
        expect(content, isNull);
        expect(keys, isNull);
      },
    );

    fuzzTest(
      'openResponse never opens a damaged message',
      seed: 0x165667b1,
      rounds: 3000,
      round: (random, tally) {
        final damaged = mutateBytes(random, response);
        expect(
          openResponse(clientKeys, damaged),
          isNull,
          reason: describeFuzzInput(damaged),
        );
      },
    );
  });

  group('whole messages', () {
    // The property behind every check of the server and of the client:
    // whatever is accepted is exactly what the other side protected.
    final client = newClient();
    final original = jsonRequest();
    final exchange = client.protect(original);
    final wire = exchange.request;

    String damagedField(FuzzRandom random, Map<String, String> headers) {
      final names = headers.keys.toList();
      return names[random.below(names.length)];
    }

    test(
      'a server accepts a damaged request only if nothing signed changed',
      timeout: const Timeout(Duration(minutes: 3 * fuzzScale)),
      () async {
        final random = FuzzRandom(0x3c6ef372);
        var accepted = 0;
        var rejected = 0;
        for (var i = 0; i < 250 * fuzzScale; i++) {
          final headers = <String, String?>{};
          Uint8List? body;
          String? method;
          switch (random.below(6)) {
            case 0:
              body = mutateBytes(random, wire.body, focusLength: 12);
            case 1:
              method = mutateText(random, wire.method);
            case 2:
              // A field that is not signed, which must be ignored.
              headers['x-unsigned-${random.below(9)}'] = 'value';
            default:
              final name = damagedField(random, wire.headers);
              headers[name] = random.oneIn(8)
                  ? null
                  : mutateText(random, wire.headers[name]!);
          }
          final damaged = alterRequest(
            wire,
            method: method,
            headers: headers,
            body: body,
          );
          final PqAcceptedRequest result;
          try {
            // A new server every round, so that a replay is not what
            // rejects the request.
            result = await newServer().open(damaged);
          } on PqException {
            rejected++;
            continue;
          } catch (error, stackTrace) {
            fail('Round $i: ${error.runtimeType}: $error\n$stackTrace');
          }
          accepted++;
          final reason = 'Round $i';
          expect(result.request.method, original.method, reason: reason);
          expect(result.request.uri, original.uri, reason: reason);
          expect(result.request.body, original.body, reason: reason);
          expect(result.request.headers, original.headers, reason: reason);
          expect(result.keyId, 'client-1', reason: reason);
        }
        expect(rejected, greaterThan(150 * fuzzScale));
        // The unsigned fields, and changes that only touch the encoding of
        // the signature fields, are accepted.
        expect(accepted, greaterThan(20 * fuzzScale));
      },
    );

    test(
      'a client accepts a damaged response only if nothing signed changed',
      timeout: const Timeout(Duration(minutes: 3 * fuzzScale)),
      () async {
        final answer = PqResponse(
          200,
          headers: {'content-type': 'application/json', 'x-id': '9'},
          body: utf8Bytes('{"order":9}'),
        );
        final wireResponse = (await newServer().open(wire)).respond(answer);
        final random = FuzzRandom(0x6a09e667);
        var accepted = 0;
        var rejected = 0;
        for (var i = 0; i < 250 * fuzzScale; i++) {
          final headers = <String, String?>{};
          Uint8List? body;
          int? status;
          switch (random.below(6)) {
            case 0:
              body = mutateBytes(random, wireResponse.body, focusLength: 40);
            case 1:
              status = 100 + random.below(500);
              if (status == wireResponse.statusCode) status++;
            case 2:
              headers['x-unsigned-${random.below(9)}'] = 'value';
            default:
              final name = damagedField(random, wireResponse.headers);
              headers[name] = random.oneIn(8)
                  ? null
                  : mutateText(random, wireResponse.headers[name]!);
          }
          final damaged = alterResponse(
            wireResponse,
            statusCode: status,
            headers: headers,
            body: body,
          );
          final PqResponse result;
          try {
            result = exchange.open(damaged);
          } on PqException {
            rejected++;
            continue;
          } catch (error, stackTrace) {
            fail('Round $i: ${error.runtimeType}: $error\n$stackTrace');
          }
          accepted++;
          final reason = 'Round $i';
          expect(result.statusCode, answer.statusCode, reason: reason);
          expect(result.body, answer.body, reason: reason);
          expect(result.headers, answer.headers, reason: reason);
        }
        expect(rejected, greaterThan(150 * fuzzScale));
        expect(accepted, greaterThan(20 * fuzzScale));
      },
    );
  });
}
