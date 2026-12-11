// Rotation of each of the three kinds of key: the signing key of a client,
// the signing key of the server and the sealing key of the server. These
// tests run on the Dart VM, as JavaScript and as WebAssembly.

import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';

/// The key that replaces [serverKey], [clientKey] or [sealingKey].
final PqSigningKey nextServerKey = strangerKey;

final PqSealingKey nextSealingKey = otherSealingKey;

/// A server that signs with [signingKey] under [keyId] and opens content
/// sealed for [sealingKeys].
PqServer serverWith({
  PqSigningKey? signingKey,
  String keyId = 'server-1',
  Map<String, Uint8List>? clientKeys,
  Map<int, PqSealingKey>? sealingKeys,
}) => PqServer(
  signingKey: signingKey ?? serverKey,
  keyId: keyId,
  clientKeys: clientKeys ?? {'client-1': clientKey.publicKey},
  sealingKeys: sealingKeys ?? {0: sealingKey},
  clock: () => testTime,
);

/// A client that accepts the server keys [serverPublicKeys] and seals for
/// [sealing] under [sealingKeyId].
PqClient clientWith({
  required Map<String, Uint8List> serverPublicKeys,
  PqSigningKey? signingKey,
  String keyId = 'client-1',
  PqSealingKey? sealing,
  int sealingKeyId = 0,
}) => PqClient(
  signingKey: signingKey ?? clientKey,
  keyId: keyId,
  serverPublicKeys: serverPublicKeys,
  serverSealingPublicKey: (sealing ?? sealingKey).publicKey,
  sealingKeyId: sealingKeyId,
  clock: () => testTime,
);

/// Sends a request from [client] to [server] and returns the opened
/// response.
Future<PqResponse> exchange(PqClient client, PqServer server) async {
  final exchange = client.protect(jsonRequest());
  final accepted = await server.open(exchange.request);
  return exchange.open(
    accepted.respond(PqResponse(200, body: utf8Bytes('{"ok":true}'))),
  );
}

Matcher throwsFailure(PqFailure reason) =>
    throwsA(isA<PqException>().having((e) => e.reason, 'reason', reason));

void main() {
  group('the signing key of the server', () {
    final client = clientWith(
      serverPublicKeys: {
        'server-1': serverKey.publicKey,
        'server-2': nextServerKey.publicKey,
      },
    );

    test('a client that knows both keys accepts the old and the new', () async {
      final before = await exchange(client, serverWith());
      final after = await exchange(
        client,
        serverWith(signingKey: nextServerKey, keyId: 'server-2'),
      );
      expect(before.statusCode, 200);
      expect(after.body, utf8Bytes('{"ok":true}'));
    });

    test('a response under a name the client does not know is rejected', () {
      final onlyNew = clientWith(
        serverPublicKeys: {'server-2': nextServerKey.publicKey},
      );
      expect(
        exchange(onlyNew, serverWith()),
        throwsFailure(PqFailure.unknownKey),
      );
    });

    test('a response under a known name with another key is rejected', () {
      // The old server signs, but claims the name of the new key.
      expect(
        exchange(client, serverWith(keyId: 'server-2')),
        throwsFailure(PqFailure.invalidSignature),
      );
    });

    test(
      'a single serverPublicKey ignores the name, as before 1.2.0',
      () async {
        final single = PqClient(
          signingKey: clientKey,
          keyId: 'client-1',
          serverPublicKey: serverKey.publicKey,
          serverSealingPublicKey: sealingKey.publicKey,
          clock: () => testTime,
        );
        final response = await exchange(single, serverWith(keyId: 'renamed'));
        expect(response.statusCode, 200);
      },
    );

    test('the client checks its arguments', () {
      PqClient build({
        Uint8List? serverPublicKey,
        Map<String, Uint8List>? serverPublicKeys,
      }) => PqClient(
        signingKey: clientKey,
        keyId: 'client-1',
        serverPublicKey: serverPublicKey,
        serverPublicKeys: serverPublicKeys,
      );
      expect(build, throwsArgumentError);
      expect(
        () => build(
          serverPublicKey: serverKey.publicKey,
          serverPublicKeys: {'server-1': serverKey.publicKey},
        ),
        throwsArgumentError,
      );
      expect(() => build(serverPublicKeys: {}), throwsArgumentError);
      expect(
        () => build(serverPublicKeys: {'': serverKey.publicKey}),
        throwsArgumentError,
      );
      expect(
        () =>
            build(serverPublicKeys: {'caf\u00e9-server': serverKey.publicKey}),
        throwsArgumentError,
      );
      expect(
        () => build(serverPublicKeys: {'server-1': Uint8List(32)}),
        throwsArgumentError,
      );
    });

    test('the client keeps its own copy of the keys', () async {
      final keys = {'server-1': Uint8List.fromList(serverKey.publicKey)};
      final copying = clientWith(serverPublicKeys: keys);
      keys['server-1']![0] ^= 1;
      keys['server-2'] = nextServerKey.publicKey;
      expect((await exchange(copying, serverWith())).statusCode, 200);
      expect(
        exchange(
          copying,
          serverWith(signingKey: nextServerKey, keyId: 'server-2'),
        ),
        throwsFailure(PqFailure.unknownKey),
      );
    });
  });

  group('the sealing key of the server', () {
    final both = serverWith(sealingKeys: {0: sealingKey, 1: nextSealingKey});
    final serverKeys = {'server-1': serverKey.publicKey};

    test('a server that holds both opens content sealed for either', () async {
      final old = clientWith(serverPublicKeys: serverKeys);
      final moved = clientWith(
        serverPublicKeys: serverKeys,
        sealing: nextSealingKey,
        sealingKeyId: 1,
      );
      expect((await exchange(old, both)).statusCode, 200);
      expect((await exchange(moved, both)).statusCode, 200);
    });

    test('once the old key is gone, a client that still uses it is '
        'rejected', () {
      final old = clientWith(serverPublicKeys: serverKeys);
      expect(
        exchange(old, serverWith(sealingKeys: {1: nextSealingKey})),
        throwsFailure(PqFailure.unknownKey),
      );
    });
  });

  group('the signing key of a client', () {
    test(
      'a server that knows both names accepts the old and the new key',
      () async {
        final server = serverWith(
          clientKeys: {
            'client-1': clientKey.publicKey,
            'client-1b': secondClientKey.publicKey,
          },
        );
        final serverKeys = {'server-1': serverKey.publicKey};
        final old = clientWith(serverPublicKeys: serverKeys);
        final moved = clientWith(
          serverPublicKeys: serverKeys,
          signingKey: secondClientKey,
          keyId: 'client-1b',
        );
        expect((await exchange(old, server)).statusCode, 200);
        expect((await exchange(moved, server)).statusCode, 200);
        expect(
          exchange(
            old,
            serverWith(clientKeys: {'client-1b': secondClientKey.publicKey}),
          ),
          throwsFailure(PqFailure.unknownKey),
        );
      },
    );
  });
}
