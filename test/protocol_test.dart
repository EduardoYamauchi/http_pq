// A client and a server exchange protected messages in memory, without a
// network. These tests run on the Dart VM, as JavaScript and as
// WebAssembly.

import 'dart:convert';
import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/src/internal/digest.dart';
import 'package:http_pq/src/internal/sealing.dart';
import 'package:http_pq/src/internal/signature.dart';
import 'package:http_pq/src/internal/structured_fields.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';

/// Whether [haystack] contains the bytes [needle].
bool containsBytes(Uint8List haystack, Uint8List needle) {
  for (var i = 0; i + needle.length <= haystack.length; i++) {
    var same = true;
    for (var j = 0; j < needle.length && same; j++) {
      same = haystack[i + j] == needle[j];
    }
    if (same) return true;
  }
  return false;
}

void main() {
  group('round trip', () {
    test('a sealed request with content, and its sealed response', () async {
      final client = newClient();
      final server = newServer();
      final exchange = client.protect(jsonRequest());
      final wire = exchange.request;

      expect(client.seals, isTrue);
      expect(wire.method, 'POST');
      expect(wire.uri, testUri);
      expect(wire.headers['content-type'], sealedRequestMediaType);
      expect(wire.headers['x-trace'], 'abc');
      expect(wire.headers.containsKey(encapsulationHeader), isFalse);
      expect(containsBytes(wire.body, utf8Bytes('"item"')), isFalse);
      expect(wire.headers['content-digest'], contentDigestOf(wire.body));

      final accepted = await server.open(wire);
      expect(accepted.keyId, 'client-1');
      expect(accepted.sealed, isTrue);
      expect(accepted.request.method, 'POST');
      expect(accepted.request.uri, testUri);
      expect(utf8.decode(accepted.request.body), '{"item":42}');
      expect(accepted.request.headers, {
        'content-type': 'application/json',
        'x-trace': 'abc',
      });

      final wireResponse = accepted.respond(
        PqResponse(
          201,
          headers: {'content-type': 'application/json', 'x-id': '9'},
          body: utf8Bytes('{"order":9}'),
        ),
      );
      expect(wireResponse.statusCode, 201);
      expect(wireResponse.headers['content-type'], sealedResponseMediaType);
      expect(containsBytes(wireResponse.body, utf8Bytes('"order"')), isFalse);

      final response = exchange.open(wireResponse);
      expect(response.statusCode, 201);
      expect(utf8.decode(response.body), '{"order":9}');
      expect(response.headers, {
        'content-type': 'application/json',
        'x-id': '9',
      });
    });

    test('a sealed request without content stays without content', () async {
      final exchange = newClient().protect(PqRequest('GET', testUri));
      final wire = exchange.request;
      expect(wire.body, isEmpty);
      expect(wire.headers.containsKey('content-type'), isFalse);
      expect(
        wire.headers[encapsulationHeader],
        matches(r'^:[A-Za-z0-9+/=]+:$'),
      );

      final accepted = await newServer().open(wire);
      expect(accepted.sealed, isTrue);
      expect(accepted.request.body, isEmpty);
      expect(accepted.request.headers, isEmpty);

      final wireResponse = accepted.respond(
        PqResponse(200, body: utf8Bytes('secret list')),
      );
      expect(wireResponse.headers['content-type'], sealedResponseMediaType);
      final response = exchange.open(wireResponse);
      expect(utf8.decode(response.body), 'secret list');
      expect(response.headers, isEmpty);
    });

    test('a response without content is signed and not sealed', () async {
      final exchange = newClient().protect(jsonRequest());
      final accepted = await newServer().open(exchange.request);
      final wireResponse = accepted.respond(
        PqResponse(204, headers: {'x-done': 'yes'}),
      );
      expect(wireResponse.body, isEmpty);
      expect(wireResponse.headers.containsKey('content-type'), isFalse);
      final response = exchange.open(wireResponse);
      expect(response.statusCode, 204);
      expect(response.body, isEmpty);
      expect(response.headers, {'x-done': 'yes'});
    });

    test('content without a media type comes back without one', () async {
      final exchange = newClient().protect(
        PqRequest('PUT', testUri, body: utf8Bytes('raw')),
      );
      final accepted = await newServer().open(exchange.request);
      expect(utf8.decode(accepted.request.body), 'raw');
      expect(accepted.request.headers, isEmpty);
      final response = exchange.open(
        accepted.respond(PqResponse(200, body: utf8Bytes('also raw'))),
      );
      expect(utf8.decode(response.body), 'also raw');
      expect(response.headers, isEmpty);
    });

    test('signing only: the content travels in the clear', () async {
      final client = newClient(seal: false);
      final exchange = client.protect(jsonRequest());
      final wire = exchange.request;
      expect(client.seals, isFalse);
      expect(utf8.decode(wire.body), '{"item":42}');
      expect(wire.headers['content-type'], 'application/json');

      final server = newServer(seal: false);
      expect(server.requireSealing, isFalse);
      final accepted = await server.open(wire);
      expect(accepted.sealed, isFalse);
      expect(utf8.decode(accepted.request.body), '{"item":42}');

      final wireResponse = accepted.respond(
        PqResponse(
          200,
          headers: {'content-type': 'text/plain'},
          body: utf8Bytes('ok'),
        ),
      );
      expect(utf8.decode(wireResponse.body), 'ok');
      final response = exchange.open(wireResponse);
      expect(utf8.decode(response.body), 'ok');
      expect(response.headers, {'content-type': 'text/plain'});
    });

    test('a server can accept sealed and unsealed requests', () async {
      final server = newServer(requireSealing: false);
      final plain = await server.open(
        newClient(seal: false).protect(jsonRequest()).request,
      );
      expect(plain.sealed, isFalse);
      final sealed = await server.open(
        newClient().protect(jsonRequest()).request,
      );
      expect(sealed.sealed, isTrue);
    });

    test('a second client is told apart by its key identifier', () async {
      final client = newClient(signingKey: secondClientKey, keyId: 'client-2');
      final accepted = await newServer().open(
        client.protect(jsonRequest()).request,
      );
      expect(accepted.keyId, 'client-2');
    });

    test('the signature parameters have the documented form', () async {
      final exchange = newClient().protect(jsonRequest());
      final created = testTime.millisecondsSinceEpoch ~/ 1000;
      expect(
        exchange.request.headers['signature-input'],
        matches(
          RegExp(
            '^pq=\\("@method" "@target-uri" "content-digest" "content-type" '
            '"x-trace"\\);created=$created;expires=${created + 60}'
            ';nonce="[A-Za-z0-9_-]{22}";keyid="client-1";alg="ml-dsa-87"'
            r';tag="http_pq/0\.1"$',
          ),
        ),
      );
      expect(
        exchange.request.headers['signature'],
        matches(r'^pq=:[A-Za-z0-9+/]+=*:$'),
      );

      final accepted = await newServer().open(exchange.request);
      final response = accepted.respond(
        PqResponse(200, headers: {'x-id': '9'}, body: utf8Bytes('ok')),
      );
      expect(
        response.headers['signature-input'],
        'pq=("@status" "content-digest" "content-type" "x-id" "@method";req '
        '"@target-uri";req "content-digest";req '
        '"signature-input";req;key="pq");created=$created'
        ';expires=${created + 60};keyid="server-1";alg="ml-dsa-87"'
        ';tag="http_pq/0.1"',
      );
    });

    test('protecting the same request twice gives different messages', () {
      final client = newClient();
      final first = client.protect(jsonRequest()).request;
      final second = client.protect(jsonRequest()).request;
      expect(
        first.headers['signature-input'],
        isNot(second.headers['signature-input']),
      );
      expect(first.body, isNot(second.body));
    });

    test('header fields that are not signed are left out', () async {
      final exchange = newClient().protect(jsonRequest());
      final accepted = await newServer().open(
        alterRequest(
          exchange.request,
          headers: {'x-forwarded-for': '10.0.0.1', 'user-agent': 'Dart'},
        ),
      );
      expect(accepted.request.headers.keys, ['content-type', 'x-trace']);

      final response = exchange.open(
        alterResponse(
          accepted.respond(PqResponse(200, body: utf8Bytes('ok'))),
          headers: {'server': 'nginx', 'x-injected': '1'},
        ),
      );
      expect(response.headers, isEmpty);
    });

    test('another signature on the message is ignored', () async {
      final exchange = newClient().protect(jsonRequest());
      final wire = exchange.request;
      final accepted = await newServer().open(
        alterRequest(
          wire,
          headers: {
            'signature-input':
                'proxy=("@method");created=1;keyid="p", '
                '${wire.headers['signature-input']}',
            'signature': 'proxy=:AAAA:, ${wire.headers['signature']}',
          },
        ),
      );
      expect(utf8.decode(accepted.request.body), '{"item":42}');
      final response = exchange.open(
        accepted.respond(PqResponse(200, body: utf8Bytes('ok'))),
      );
      expect(utf8.decode(response.body), 'ok');
    });

    test('a signature without the alg parameter is accepted', () async {
      final wire = resignRequest(
        newClient().protect(jsonRequest()).request,
        clientKey,
        change: (parameters) => parameters.remove('alg'),
      );
      final accepted = await newServer().open(wire);
      expect(accepted.keyId, 'client-1');
    });
  });

  group('a request is rejected when', () {
    late PqClient client;
    late PqServer server;
    late PqRequest wire;

    setUp(() {
      client = newClient();
      server = newServer();
      wire = client.protect(jsonRequest()).request;
    });

    test('the method was changed', () {
      expect(
        server.open(alterRequest(wire, method: 'PUT')),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('the path was changed', () {
      expect(
        server.open(
          alterRequest(wire, uri: Uri.parse('https://api.example/admin?id=7')),
        ),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('the query was changed', () {
      expect(
        server.open(
          alterRequest(wire, uri: Uri.parse('https://api.example/orders?id=8')),
        ),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('the host or the scheme was changed', () {
      expect(
        server.open(
          alterRequest(
            wire,
            uri: Uri.parse('https://evil.example/orders?id=7'),
          ),
        ),
        rejectsWith(PqFailure.invalidSignature),
      );
      expect(
        server.open(
          alterRequest(wire, uri: Uri.parse('http://api.example/orders?id=7')),
        ),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('the content was changed', () {
      final body = Uint8List.fromList(wire.body);
      body[body.length - 1] ^= 1;
      expect(
        server.open(alterRequest(wire, body: body)),
        rejectsWith(PqFailure.digestMismatch),
      );
      expect(
        server.open(alterRequest(wire, body: Uint8List(0))),
        rejectsWith(PqFailure.digestMismatch),
      );
    });

    test('the content and its digest were changed', () {
      final body = utf8Bytes('{"item":43}');
      expect(
        server.open(
          alterRequest(
            wire,
            body: body,
            headers: {'content-digest': contentDigestOf(body)},
          ),
        ),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('the digest field was removed or is malformed', () {
      expect(
        server.open(alterRequest(wire, headers: {'content-digest': null})),
        rejectsWith(PqFailure.malformedMessage),
      );
      // A signed digest that is not one: sign it, so that the signature
      // is not what fails.
      for (final digest in ['sha-512=1', 'sha-256=:AAAA:', '"text"']) {
        expect(
          server.open(
            resignRequest(
              alterRequest(wire, headers: {'content-digest': digest}),
              clientKey,
            ),
          ),
          rejectsWith(PqFailure.digestMismatch),
          reason: digest,
        );
      }
    });

    test('a signed header field was changed or removed', () {
      expect(
        server.open(alterRequest(wire, headers: {'x-trace': 'abd'})),
        rejectsWith(PqFailure.invalidSignature),
      );
      expect(
        server.open(alterRequest(wire, headers: {'x-trace': null})),
        rejectsWith(PqFailure.malformedMessage),
      );
    });

    test('the signature was changed', () {
      final signature =
          (parseSfDictionary(wire.headers['signature']!)!['pq']! as SfItem)
                  .value
              as SfBytes;
      final damaged = Uint8List.fromList(signature.value);
      damaged[100] ^= 0x10;
      expect(
        server.open(
          alterRequest(
            wire,
            headers: {
              'signature': serializeSfDictionary({
                'pq': SfItem(SfBytes(damaged)),
              }),
            },
          ),
        ),
        rejectsWith(PqFailure.invalidSignature),
      );
      // A signature of the wrong length.
      expect(
        server.open(
          alterRequest(
            wire,
            headers: {
              'signature': serializeSfDictionary({
                'pq': SfItem(SfBytes(damaged.sublist(1))),
              }),
            },
          ),
        ),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('the signature parameters were changed', () {
      final input = wire.headers['signature-input']!;
      expect(
        server.open(
          alterRequest(
            wire,
            headers: {
              'signature-input': input.replaceFirst(
                'keyid="client-1"',
                'keyid="client-2"',
              ),
            },
          ),
        ),
        rejectsWith(PqFailure.invalidSignature),
      );
      final created = testTime.millisecondsSinceEpoch ~/ 1000;
      expect(
        server.open(
          alterRequest(
            wire,
            headers: {
              'signature-input': input.replaceFirst(
                'expires=${created + 60}',
                'expires=${created + 200}',
              ),
            },
          ),
        ),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('it has no signature', () {
      expect(
        server.open(alterRequest(wire, headers: {'signature': null})),
        rejectsWith(PqFailure.missingSignature),
      );
      expect(
        server.open(alterRequest(wire, headers: {'signature-input': null})),
        rejectsWith(PqFailure.missingSignature),
      );
      expect(
        server.open(jsonRequest()),
        rejectsWith(PqFailure.missingSignature),
      );
    });

    test('its signature has another tag, or none', () {
      expect(
        server.open(
          resignRequest(
            wire,
            clientKey,
            change: (parameters) =>
                parameters['tag'] = const SfString('http_pq/9'),
          ),
        ),
        rejectsWith(PqFailure.missingSignature),
      );
      expect(
        server.open(
          resignRequest(
            wire,
            clientKey,
            change: (parameters) => parameters.remove('tag'),
          ),
        ),
        rejectsWith(PqFailure.missingSignature),
      );
    });

    test('two signatures carry the tag', () {
      final input = wire.headers['signature-input']!;
      final signature = wire.headers['signature']!;
      expect(
        server.open(
          alterRequest(
            wire,
            headers: {
              'signature-input': '$input, ${input.replaceFirst('pq=', 'b=')}',
              'signature': '$signature, ${signature.replaceFirst('pq=', 'b=')}',
            },
          ),
        ),
        rejectsWith(PqFailure.malformedMessage),
      );
    });

    test('the signature fields are malformed', () {
      final input = wire.headers['signature-input']!;
      final signature = wire.headers['signature']!;
      final cases = {
        'not a dictionary': {'signature-input': '("@method"'},
        'signature not a dictionary': {'signature': ':AAAA'},
        'no signature under the label': {
          'signature': signature.replaceFirst('pq=', 'other='),
        },
        'signature not a byte sequence': {'signature': 'pq="text"'},
        'signature an inner list': {'signature': 'pq=(:AAAA:)'},
        'input not an inner list': {
          'signature-input': 'pq="@method";tag="http_pq/0.1"',
        },
        'created missing': {
          'signature-input': input.replaceFirst(RegExp('created=[0-9]+;'), ''),
        },
        'created not an integer': {
          'signature-input': input.replaceFirst(
            RegExp('created=[0-9]+'),
            'created="now"',
          ),
        },
        'expires missing': {
          'signature-input': input.replaceFirst(RegExp('expires=[0-9]+;'), ''),
        },
        'keyid missing': {
          'signature-input': input.replaceFirst('keyid="client-1";', ''),
        },
        'keyid not a string': {
          'signature-input': input.replaceFirst(
            'keyid="client-1"',
            'keyid=client-1',
          ),
        },
        'nonce not a string': {
          'signature-input': input.replaceFirst(
            RegExp('nonce="[^"]+"'),
            'nonce=7',
          ),
        },
      };
      cases.forEach((name, headers) {
        expect(
          server.open(alterRequest(wire, headers: headers)),
          rejectsWith(
            name == 'input not an inner list'
                ? PqFailure.missingSignature
                : PqFailure.malformedMessage,
          ),
          reason: name,
        );
      });
    });

    test('its signature has no nonce', () {
      expect(
        server.open(
          resignRequest(
            wire,
            clientKey,
            change: (parameters) => parameters.remove('nonce'),
          ),
        ),
        rejectsWith(PqFailure.malformedMessage),
      );
    });

    test('its signature names another algorithm', () {
      for (final SfBareItem algorithm in const [
        SfString('ml-dsa-65'),
        SfString('ed25519'),
        SfToken('ml-dsa-87'),
      ]) {
        expect(
          server.open(
            resignRequest(
              wire,
              clientKey,
              change: (parameters) => parameters['alg'] = algorithm,
            ),
          ),
          rejectsWith(PqFailure.invalidSignature),
        );
      }
    });

    test('its signature does not cover the method, the address or the '
        'digest', () {
      for (final name in ['@method', '@target-uri', 'content-digest']) {
        expect(
          server.open(
            resignRequest(
              wire,
              clientKey,
              covered: (covered) => [
                for (final item in covered)
                  if ((item.value as SfString).value != name) item,
              ],
            ),
          ),
          rejectsWith(PqFailure.insufficientCoverage),
          reason: name,
        );
      }
      // The parts of the address do not replace the whole.
      expect(
        server.open(
          resignRequest(
            wire,
            clientKey,
            covered: (covered) => [
              for (final item in covered)
                if ((item.value as SfString).value == '@target-uri') ...[
                  component('@authority'),
                  component('@path'),
                  component('@query'),
                ] else
                  item,
            ],
          ),
        ),
        rejectsWith(PqFailure.insufficientCoverage),
      );
    });

    test('its signature covers a component this package does not '
        'support', () {
      expect(
        server.open(
          resignRequest(
            alterRequest(wire, headers: {'x-list': 'a, b'}),
            clientKey,
            covered: (covered) => [...covered, component('x-list')],
          ),
        ),
        completes,
      );
      final input = wire.headers['signature-input']!;
      for (final extra in [
        '"@query-param";name="id"',
        '"x-trace";sf',
        '"x-trace";bs',
        '"x-trace";tr',
        '"@status"',
        '"@method";req',
        '"@unknown"',
        '"X-Trace"',
        '"x-trace"',
        'x-trace',
      ]) {
        expect(
          server.open(
            alterRequest(
              wire,
              headers: {
                'signature-input': input.replaceFirst(
                  '"@method"',
                  '"@method" $extra',
                ),
              },
            ),
          ),
          rejectsWith(PqFailure.malformedMessage),
          reason: extra,
        );
      }
    });

    test('it has expired', () async {
      final clock = TestClock();
      final lenient = newServer(clock: clock.call);
      // Valid for 60 seconds, and the server allows 60 seconds of skew.
      clock.advance(const Duration(seconds: 119));
      await lenient.open(client.protect(jsonRequest()).request);
      final late = client.protect(jsonRequest()).request;
      clock.advance(const Duration(seconds: 1));
      expect(lenient.open(late), rejectsWith(PqFailure.outsideTimeWindow));
    });

    test('it was created in the future', () async {
      final clock = TestClock();
      final lenient = newServer(clock: clock.call);
      clock.now = testTime.subtract(const Duration(seconds: 60));
      await lenient.open(client.protect(jsonRequest()).request);
      clock.now = testTime.subtract(const Duration(seconds: 61));
      expect(
        lenient.open(client.protect(jsonRequest()).request),
        rejectsWith(PqFailure.outsideTimeWindow),
      );
    });

    test('it is valid for too long', () async {
      final patient = newClient(validity: const Duration(minutes: 5));
      await server.open(patient.protect(jsonRequest()).request);
      final greedy = newClient(validity: const Duration(seconds: 301));
      expect(
        server.open(greedy.protect(jsonRequest()).request),
        rejectsWith(PqFailure.outsideTimeWindow),
      );
    });

    test('it expires before it was created', () {
      final created = testTime.millisecondsSinceEpoch ~/ 1000;
      for (final expires in [created, created - 1]) {
        expect(
          server.open(
            resignRequest(
              wire,
              clientKey,
              change: (parameters) =>
                  parameters['expires'] = SfInteger(expires),
            ),
          ),
          rejectsWith(PqFailure.outsideTimeWindow),
        );
      }
    });

    test('it is sent a second time', () async {
      await server.open(wire);
      expect(server.open(wire), rejectsWith(PqFailure.replayed));
      // Another request of the same client is fine.
      await server.open(client.protect(jsonRequest()).request);
    });

    test('the nonce store is full', () async {
      final small = newServer(
        nonceStore: MemoryNonceStore(capacity: 1, clock: () => testTime),
      );
      await small.open(wire);
      expect(
        small.open(client.protect(jsonRequest()).request),
        rejectsWith(PqFailure.replayed),
      );
    });

    test('a rejected request does not use up its nonce', () async {
      final body = Uint8List.fromList(wire.body);
      body[0] ^= 1;
      await expectLater(
        server.open(alterRequest(wire, body: body)),
        rejectsWith(PqFailure.digestMismatch),
      );
      await server.open(wire);
    });

    test('it is signed with a key the server does not know', () {
      expect(
        server.open(
          newClient(signingKey: strangerKey).protect(jsonRequest()).request,
        ),
        // The stranger claims the name of a known client. The content is
        // sealed for the stranger's key, but the signature fails first.
        rejectsWith(PqFailure.invalidSignature),
      );
      expect(
        server.open(
          newClient(
            signingKey: strangerKey,
            keyId: 'stranger',
          ).protect(jsonRequest()).request,
        ),
        rejectsWith(PqFailure.unknownKey),
      );
      expect(
        server.open(
          newClient(keyId: 'client-2').protect(jsonRequest()).request,
        ),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('its content is not sealed and the server requires sealing', () {
      expect(
        server.open(newClient(seal: false).protect(jsonRequest()).request),
        rejectsWith(PqFailure.sealingRequired),
      );
      expect(
        server.open(
          newClient(seal: false).protect(PqRequest('GET', testUri)).request,
        ),
        rejectsWith(PqFailure.sealingRequired),
      );
      // The media type of sealed content counts only when it is signed.
      expect(
        server.open(
          resignRequest(
            wire,
            clientKey,
            covered: (covered) => [
              for (final item in covered)
                if ((item.value as SfString).value != 'content-type') item,
            ],
          ),
        ),
        rejectsWith(PqFailure.sealingRequired),
      );
    });

    test('it is sealed for a key the server does not hold', () {
      expect(
        server.open(
          newClient(
            serverSealingPublicKey: otherSealingKey.publicKey,
          ).protect(jsonRequest()).request,
        ),
        rejectsWith(PqFailure.openFailed),
      );
      expect(
        server.open(newClient(sealingKeyId: 5).protect(jsonRequest()).request),
        rejectsWith(PqFailure.unknownKey),
      );
      expect(
        newServer(seal: false).open(wire),
        rejectsWith(PqFailure.unknownKey),
      );
    });

    test('another client signs the sealed content of this one', () {
      // client-2 saw the sealed content of client-1 and sends it under its
      // own name, hoping the server opens it for client-2.
      final taken = resignRequest(
        wire,
        secondClientKey,
        change: (parameters) {
          parameters['keyid'] = const SfString('client-2');
          parameters['nonce'] = const SfString('AAAAAAAAAAAAAAAAAAAAAA');
        },
      );
      expect(server.open(taken), rejectsWith(PqFailure.openFailed));
    });

    test('the sealed content is damaged before it is signed', () {
      final body = Uint8List.fromList(wire.body);
      body[body.length - 1] ^= 1;
      expect(
        server.open(
          resignRequest(
            alterRequest(
              wire,
              body: body,
              headers: {'content-digest': contentDigestOf(body)},
            ),
            clientKey,
          ),
        ),
        rejectsWith(PqFailure.openFailed),
      );
    });

    test('the sealed content has a malformed form', () {
      var count = 0;
      PqRequest signed(Uint8List body, Map<String, String?> headers) {
        final altered = alterRequest(
          wire,
          body: body,
          headers: {'content-digest': contentDigestOf(body), ...headers},
        );
        return resignRequest(
          altered,
          clientKey,
          covered: (covered) => [
            for (final item in covered)
              if (altered.headers.containsKey((item.value as SfString).value) ||
                  (item.value as SfString).value.startsWith('@'))
                item,
            if (headers[encapsulationHeader] != null)
              component(encapsulationHeader),
          ],
          // Every attempt is a request of its own.
          change: (parameters) =>
              parameters['nonce'] = SfString('attempt-${count++}'),
        );
      }

      final none = Uint8List(0);
      final inField = newClient().protect(PqRequest('GET', testUri)).request;
      final field = inField.headers[encapsulationHeader]!;

      // Too short to be an Encapsulated Request.
      expect(
        server.open(signed(Uint8List(100), {})),
        rejectsWith(PqFailure.malformedMessage),
      );
      // Another HPKE ciphersuite.
      final otherSuite = Uint8List.fromList(wire.body);
      otherSuite[2] = 0x20;
      expect(
        server.open(signed(otherSuite, {})),
        rejectsWith(PqFailure.malformedMessage),
      );
      // In the field and in the content at once.
      expect(
        server.open(signed(wire.body, {encapsulationHeader: field})),
        rejectsWith(PqFailure.malformedMessage),
      );
      // In the field, with content that is not sealed.
      expect(
        server.open(
          signed(utf8Bytes('x'), {
            encapsulationHeader: field,
            'content-type': 'text/plain',
          }),
        ),
        rejectsWith(PqFailure.malformedMessage),
      );
      // A field that is not a Byte Sequence.
      for (final value in ['abc', '"abc"', ':AAAA', ':AAAA:, :AAAA:']) {
        expect(
          server.open(
            signed(none, {encapsulationHeader: value, 'content-type': null}),
          ),
          rejectsWith(PqFailure.malformedMessage),
          reason: value,
        );
      }
      // A Byte Sequence that is too short.
      expect(
        server.open(
          signed(none, {encapsulationHeader: ':AAAA:', 'content-type': null}),
        ),
        rejectsWith(PqFailure.malformedMessage),
      );
    });
  });

  group('a response is rejected when', () {
    late PqExchange exchange;
    late PqAcceptedRequest accepted;
    late PqResponse wire;

    setUp(() async {
      exchange = newClient().protect(jsonRequest());
      accepted = await newServer().open(exchange.request);
      wire = accepted.respond(
        PqResponse(
          200,
          headers: {'content-type': 'application/json', 'x-id': '9'},
          body: utf8Bytes('{"order":9}'),
        ),
      );
    });

    test('the status code was changed', () {
      expect(
        () => exchange.open(alterResponse(wire, statusCode: 500)),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('the content was changed', () {
      final body = Uint8List.fromList(wire.body);
      body[40] ^= 1;
      expect(
        () => exchange.open(alterResponse(wire, body: body)),
        rejectsWith(PqFailure.digestMismatch),
      );
      expect(
        () => exchange.open(
          alterResponse(
            wire,
            body: body,
            headers: {'content-digest': contentDigestOf(body)},
          ),
        ),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('a signed header field was changed or removed', () {
      expect(
        () => exchange.open(alterResponse(wire, headers: {'x-id': '10'})),
        rejectsWith(PqFailure.invalidSignature),
      );
      expect(
        () => exchange.open(alterResponse(wire, headers: {'x-id': null})),
        rejectsWith(PqFailure.malformedMessage),
      );
    });

    test('it has no signature', () {
      expect(
        () => exchange.open(PqResponse(401)),
        throwsA(
          isA<PqException>()
              .having((e) => e.reason, 'reason', PqFailure.missingSignature)
              .having((e) => e.message, 'message', contains('status 401')),
        ),
      );
      expect(
        () => exchange.open(alterResponse(wire, headers: {'signature': null})),
        rejectsWith(PqFailure.missingSignature),
      );
    });

    test('its signature fields are malformed', () {
      expect(
        () => exchange.open(alterResponse(wire, headers: {'signature': '"x'})),
        rejectsWith(PqFailure.malformedMessage),
      );
    });

    test('it is signed with another key', () {
      expect(
        () =>
            exchange.open(resignResponse(wire, exchange.request, strangerKey)),
        rejectsWith(PqFailure.invalidSignature),
      );
      // The key of a client does not sign for the server either.
      expect(
        () => exchange.open(resignResponse(wire, exchange.request, clientKey)),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('it answers another request', () async {
      final client = newClient();
      final server = newServer();
      final first = client.protect(jsonRequest());
      final second = client.protect(jsonRequest());
      final toFirst = (await server.open(
        first.request,
      )).respond(PqResponse(200, body: utf8Bytes('first')));
      final toSecond = (await server.open(
        second.request,
      )).respond(PqResponse(200, body: utf8Bytes('second')));
      expect(utf8.decode(first.open(toFirst).body), 'first');
      expect(
        () => first.open(toSecond),
        rejectsWith(PqFailure.invalidSignature),
      );
      expect(
        () => second.open(toFirst),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('it has expired, or was created in the future', () async {
      final clock = TestClock();
      final client = newClient(clock: clock.call);
      final patient = client.protect(jsonRequest());
      final response = (await newServer().open(
        patient.request,
      )).respond(PqResponse(200));
      clock.advance(const Duration(seconds: 119));
      expect(patient.open(response).statusCode, 200);
      clock.advance(const Duration(seconds: 1));
      expect(
        () => patient.open(response),
        rejectsWith(PqFailure.outsideTimeWindow),
      );
      clock.now = testTime.subtract(const Duration(seconds: 61));
      expect(
        () => patient.open(response),
        rejectsWith(PqFailure.outsideTimeWindow),
      );
    });

    test('its signature does not cover what binds it to the request', () {
      for (final missing in [
        component('@status'),
        component('content-digest'),
        requestComponent('@method'),
        requestComponent('@target-uri'),
        requestComponent('content-digest'),
        requestSignatureInputComponent('pq'),
      ]) {
        expect(
          () => exchange.open(
            resignResponse(
              wire,
              exchange.request,
              serverKey,
              covered: (covered) => [
                for (final item in covered)
                  if (!sameComponent(item, missing)) item,
              ],
            ),
          ),
          rejectsWith(PqFailure.insufficientCoverage),
          reason: serializeSfMember(missing),
        );
      }
    });

    test('its content is not sealed and the request was', () {
      final body = utf8Bytes('{"order":9}');
      final plain = resignResponse(
        alterResponse(
          wire,
          body: body,
          headers: {
            'content-type': 'application/json',
            'content-digest': contentDigestOf(body),
          },
        ),
        exchange.request,
        serverKey,
      );
      expect(
        () => exchange.open(plain),
        rejectsWith(PqFailure.sealingRequired),
      );
    });

    test('its sealed content does not open', () async {
      final body = Uint8List.fromList(wire.body);
      body[body.length - 1] ^= 1;
      expect(
        () => exchange.open(
          resignResponse(
            alterResponse(
              wire,
              body: body,
              headers: {'content-digest': contentDigestOf(body)},
            ),
            exchange.request,
            serverKey,
          ),
        ),
        rejectsWith(PqFailure.openFailed),
      );

      // A sealed response to a request that was not sealed.
      final plainExchange = newClient(seal: false).protect(jsonRequest());
      final plainAccepted = await newServer(
        seal: false,
      ).open(plainExchange.request);
      expect(
        () => plainExchange.open(
          plainAccepted.respond(
            PqResponse(
              200,
              headers: {'content-type': sealedResponseMediaType},
              body: wire.body,
            ),
          ),
        ),
        rejectsWith(PqFailure.openFailed),
      );
    });
  });

  group('arguments', () {
    test('a client refuses keys and settings that cannot work', () {
      PqClient make({
        String keyId = 'client-1',
        Uint8List? serverPublicKey,
        Uint8List? serverSealingPublicKey,
        int sealingKeyId = 0,
        Duration validity = const Duration(seconds: 60),
        Duration clockSkew = const Duration(seconds: 60),
      }) => PqClient(
        signingKey: clientKey,
        keyId: keyId,
        serverPublicKey: serverPublicKey ?? serverKey.publicKey,
        serverSealingPublicKey: serverSealingPublicKey,
        sealingKeyId: sealingKeyId,
        validity: validity,
        clockSkew: clockSkew,
      );

      expect(make().seals, isFalse);
      expect(() => make(keyId: ''), throwsArgumentError);
      expect(() => make(keyId: 'cl\u00e9'), throwsArgumentError);
      expect(() => make(keyId: 'a\tb'), throwsArgumentError);
      expect(() => make(keyId: 'a\nb'), throwsArgumentError);
      expect(
        () => make(serverPublicKey: sealingKey.publicKey),
        throwsArgumentError,
      );
      expect(
        () => make(serverSealingPublicKey: serverKey.publicKey),
        throwsArgumentError,
      );
      expect(() => make(sealingKeyId: -1), throwsArgumentError);
      expect(() => make(sealingKeyId: 256), throwsArgumentError);
      expect(() => make(validity: Duration.zero), throwsArgumentError);
      expect(
        () => make(clockSkew: const Duration(seconds: -1)),
        throwsArgumentError,
      );
    });

    test('a client refuses requests that cannot be protected', () {
      final client = newClient();
      PqExchange protect(
        String method,
        String uri, [
        Map<String, String>? headers,
      ]) => client.protect(PqRequest(method, Uri.parse(uri), headers: headers));

      expect(() => protect('GE T', 'https://a.example/'), throwsArgumentError);
      expect(() => protect('', 'https://a.example/'), throwsArgumentError);
      expect(() => protect('GET', '/relative'), throwsArgumentError);
      expect(() => protect('GET', 'ftp://a.example/'), throwsArgumentError);
      expect(() => protect('GET', 'https:///path'), throwsArgumentError);
      expect(
        () => protect('GET', 'https://user:pw@a.example/'),
        throwsArgumentError,
      );
      for (final name in [
        'signature',
        'Signature-Input',
        'content-digest',
        'content-length',
        'http-pq-encapsulation',
        'host',
        'connection',
        'transfer-encoding',
        'bad name',
        '',
      ]) {
        expect(
          () => protect('GET', 'https://a.example/', {name: 'x'}),
          throwsArgumentError,
          reason: name,
        );
      }
      expect(
        () => protect('GET', 'https://a.example/', {'x-a': 'caf\u00e9'}),
        throwsArgumentError,
      );
      expect(
        () => protect('GET', 'https://a.example/', {'x-a': 'a\r\nx-b: c'}),
        throwsArgumentError,
      );
      // A lowercase method and an http address are fine.
      expect(protect('get', 'http://a.example').request.method, 'get');
    });

    test('a server refuses keys and settings that cannot work', () {
      PqServer make({
        String keyId = 'server-1',
        Map<String, Uint8List>? clientKeys,
        Map<int, PqSealingKey> sealingKeys = const {},
        bool? requireSealing,
        Duration maxValidity = const Duration(minutes: 5),
        Duration clockSkew = const Duration(seconds: 60),
        Duration responseValidity = const Duration(seconds: 60),
      }) => PqServer(
        signingKey: serverKey,
        keyId: keyId,
        clientKeys: clientKeys ?? {'client-1': clientKey.publicKey},
        sealingKeys: sealingKeys,
        requireSealing: requireSealing,
        maxValidity: maxValidity,
        clockSkew: clockSkew,
        responseValidity: responseValidity,
      );

      expect(make().requireSealing, isFalse);
      expect(make(sealingKeys: {7: sealingKey}).requireSealing, isTrue);
      expect(() => make(keyId: ''), throwsArgumentError);
      expect(
        () => make(clientKeys: {'': clientKey.publicKey}),
        throwsArgumentError,
      );
      expect(
        () => make(clientKeys: {'client-1': Uint8List(32)}),
        throwsArgumentError,
      );
      expect(() => make(sealingKeys: {256: sealingKey}), throwsArgumentError);
      expect(() => make(sealingKeys: {-1: sealingKey}), throwsArgumentError);
      expect(() => make(requireSealing: true), throwsArgumentError);
      expect(() => make(maxValidity: Duration.zero), throwsArgumentError);
      expect(() => make(responseValidity: Duration.zero), throwsArgumentError);
      expect(
        () => make(clockSkew: const Duration(seconds: -1)),
        throwsArgumentError,
      );
    });

    test('a server refuses responses that cannot be protected', () async {
      final accepted = await newServer().open(
        newClient().protect(jsonRequest()).request,
      );
      expect(() => accepted.respond(PqResponse(199)), throwsArgumentError);
      expect(() => accepted.respond(PqResponse(600)), throwsArgumentError);
      expect(
        () => accepted.respond(PqResponse(200, headers: {'signature': 'x'})),
        throwsArgumentError,
      );
      expect(
        () => accepted.respond(PqResponse(200, headers: {'x-a': '\u0000'})),
        throwsArgumentError,
      );
      // One request can be answered more than once, for example to retry.
      expect(accepted.respond(PqResponse(200)).statusCode, 200);
      expect(accepted.respond(PqResponse(599)).statusCode, 599);
    });

    test('the configured keys are copied', () async {
      final clientPublic = Uint8List.fromList(clientKey.publicKey);
      final serverPublic = Uint8List.fromList(serverKey.publicKey);
      final server = PqServer(
        signingKey: serverKey,
        keyId: 'server-1',
        clientKeys: {'client-1': clientPublic},
      );
      final client = PqClient(
        signingKey: clientKey,
        keyId: 'client-1',
        serverPublicKey: serverPublic,
      );
      clientPublic.fillRange(0, clientPublic.length, 0);
      serverPublic.fillRange(0, serverPublic.length, 0);
      final exchange = client.protect(jsonRequest());
      final accepted = await server.open(exchange.request);
      expect(exchange.open(accepted.respond(PqResponse(200))).statusCode, 200);
    });
  });
}
