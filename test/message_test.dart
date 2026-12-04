// The plain data types of the public API: messages, keys and the
// exception.

import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';

void main() {
  group('PqRequest and PqResponse', () {
    test('lowercase the names and trim the values of header fields', () {
      final request = PqRequest(
        'GET',
        Uri.parse('https://a.example/'),
        headers: {'Content-Type': '  text/plain \t', 'X-A': 'b'},
      );
      expect(request.headers, {'content-type': 'text/plain', 'x-a': 'b'});
      final response = PqResponse(200, headers: {'X-A': '\tb  c '});
      expect(response.headers, {'x-a': 'b  c'});
    });

    test('join fields whose names differ in case only', () {
      final request = PqRequest(
        'GET',
        Uri.parse('https://a.example/'),
        headers: {
          'Accept': 'text/plain',
          'accept': 'text/html',
          'ACCEPT': '*/*',
        },
      );
      expect(request.headers, {'accept': 'text/plain, text/html, */*'});
    });

    test('default to no header fields and empty content', () {
      final request = PqRequest('GET', Uri.parse('https://a.example/'));
      expect(request.method, 'GET');
      expect(request.uri.host, 'a.example');
      expect(request.headers, isEmpty);
      expect(request.body, isEmpty);
      final response = PqResponse(404);
      expect(response.statusCode, 404);
      expect(response.headers, isEmpty);
      expect(response.body, isEmpty);
    });

    test('have header fields that cannot be modified', () {
      final request = PqRequest(
        'GET',
        Uri.parse('https://a.example/'),
        headers: {'a': 'b'},
      );
      expect(() => request.headers['c'] = 'd', throwsUnsupportedError);
      expect(() => PqResponse(200).headers['c'] = 'd', throwsUnsupportedError);
    });

    test('never throw from their constructors', () {
      final request = PqRequest(
        'not a method',
        Uri(path: 'relative'),
        headers: {'bad name': 'caf\u00e9\n', '': ''},
        body: Uint8List(3),
      );
      expect(request.headers, hasLength(2));
      expect(PqResponse(-1, headers: {'\u0000': '\u0000'}).statusCode, -1);
    });
  });

  group('PqSigningKey', () {
    test('has the lengths of ML-DSA-87', () {
      expect(PqSigningKey.seedLength, 32);
      expect(PqSigningKey.publicKeyLength, 2592);
      expect(clientKey.seed, hasLength(32));
      expect(clientKey.publicKey, hasLength(2592));
    });

    test('is determined by its seed', () {
      final again = PqSigningKey.fromSeed(clientKey.seed);
      expect(again.publicKey, clientKey.publicKey);
      expect(again.publicKey, isNot(serverKey.publicKey));
    });

    test('generates keys that differ and that work', () async {
      final a = PqSigningKey.generate();
      final b = PqSigningKey.generate();
      expect(a.seed, isNot(b.seed));
      expect(a.publicKey, isNot(b.publicKey));
      expect(PqSigningKey.fromSeed(a.seed).publicKey, a.publicKey);

      final server = PqServer(
        signingKey: b,
        keyId: 's',
        clientKeys: {'c': a.publicKey},
      );
      final client = PqClient(
        signingKey: a,
        keyId: 'c',
        serverPublicKey: b.publicKey,
      );
      final exchange = client.protect(jsonRequest());
      final accepted = await server.open(exchange.request);
      expect(exchange.open(accepted.respond(PqResponse(200))).statusCode, 200);
    });

    test('refuses a seed of the wrong length', () {
      expect(() => PqSigningKey.fromSeed(Uint8List(31)), throwsArgumentError);
      expect(() => PqSigningKey.fromSeed(Uint8List(64)), throwsArgumentError);
    });
  });

  group('PqSealingKey', () {
    test('has the lengths of ML-KEM-1024', () {
      expect(PqSealingKey.seedLength, 64);
      expect(PqSealingKey.publicKeyLength, 1568);
      expect(sealingKey.seed, hasLength(64));
      expect(sealingKey.publicKey, hasLength(1568));
    });

    test('is determined by its seed', () {
      final again = PqSealingKey.fromSeed(sealingKey.seed);
      expect(again.publicKey, sealingKey.publicKey);
      expect(again.publicKey, isNot(otherSealingKey.publicKey));
    });

    test('generates keys that differ and that work', () async {
      final a = PqSealingKey.generate();
      final b = PqSealingKey.generate();
      expect(a.seed, isNot(b.seed));
      expect(a.publicKey, isNot(b.publicKey));

      final server = PqServer(
        signingKey: serverKey,
        keyId: 's',
        clientKeys: {'client-1': clientKey.publicKey},
        sealingKeys: {3: a},
        clock: () => testTime,
      );
      final accepted = await server.open(
        newClient(
          serverSealingPublicKey: a.publicKey,
          sealingKeyId: 3,
        ).protect(jsonRequest()).request,
      );
      expect(accepted.sealed, isTrue);
    });

    test('refuses a seed of the wrong length', () {
      expect(() => PqSealingKey.fromSeed(Uint8List(32)), throwsArgumentError);
      expect(() => PqSealingKey.fromSeed(Uint8List(65)), throwsArgumentError);
    });
  });

  group('PqClient', () {
    test('refuses a sealing key that is not an ML-KEM-1024 key', () {
      // 1568 bytes that fail the modulus check of FIPS 203.
      final invalid = Uint8List(PqSealingKey.publicKeyLength)
        ..fillRange(0, PqSealingKey.publicKeyLength, 0xff);
      expect(
        () => newClient(serverSealingPublicKey: invalid),
        throwsArgumentError,
      );
    });
  });

  group('PqException', () {
    test('says what failed', () {
      const exception = PqException(
        PqFailure.replayed,
        'Seen before.',
        cause: 'the cause',
      );
      expect(exception.reason, PqFailure.replayed);
      expect(exception.message, 'Seen before.');
      expect(exception.cause, 'the cause');
      expect('$exception', 'PqException(replayed): Seen before.');
      expect(exception, isA<Exception>());
      expect(const PqException(PqFailure.transport, 'x').cause, isNull);
    });

    test('has a reason for every kind of failure', () {
      expect(PqFailure.values.map((failure) => failure.name), [
        'missingSignature',
        'malformedMessage',
        'insufficientCoverage',
        'unknownKey',
        'invalidSignature',
        'digestMismatch',
        'outsideTimeWindow',
        'replayed',
        'sealingRequired',
        'openFailed',
        'transport',
      ]);
    });
  });
}
