// PqClient in a browser, with the transport on `fetch`, against a server
// that the test runner starts on the Dart VM (test/hybrid/server.dart).
// The same tests run compiled to JavaScript and to WebAssembly.

@TestOn('browser')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/web.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';

/// Lets a test change what goes to `fetch` and what comes back.
final class MeddlingTransport implements PqTransport {
  MeddlingTransport({this.onRequest, this.onResponse});

  final PqRequest Function(PqRequest request)? onRequest;
  final PqResponse Function(PqResponse response)? onResponse;
  final PqTransport _inner = PqTransport();

  @override
  Future<PqResponse> send(PqRequest request) async {
    final response = await _inner.send(onRequest?.call(request) ?? request);
    return onResponse?.call(response) ?? response;
  }

  @override
  void close() => _inner.close();
}

void main() {
  late String origin;

  setUpAll(() async {
    final channel = spawnHybridUri('hybrid/server.dart');
    // The port crosses a JavaScript message channel, where it can arrive
    // as a double.
    final port = (await channel.stream.first as num).toInt();
    origin = 'http://127.0.0.1:$port';
  });

  PqClient client({bool seal = true, PqTransport? transport}) =>
      newClient(seal: seal, transport: transport, clock: DateTime.now);

  test('the default transport is the one on fetch', () {
    expect(PqTransport(), isA<PqFetchTransport>());
    expect(PqFetchTransport().maxResponseLength, 16 * 1024 * 1024);
  });

  test('a sealed POST and its sealed response', () async {
    final response = await client().post(
      Uri.parse('$origin/sealed/echo?a=1&b=two'),
      utf8Bytes('{"item":42}'),
      headers: {'content-type': 'application/json', 'x-trace': 'abc'},
    );
    expect(response.statusCode, 200);
    expect(utf8.decode(response.body), '{"item":42}');
    expect(response.headers, {
      'content-type': 'application/json',
      'x-method': 'POST',
      'x-query': 'a=1&b=two',
      'x-key': 'client-1',
      'x-sealed': 'true',
    });
  });

  test('a sealed GET', () async {
    final response = await client().get(Uri.parse('$origin/sealed/list'));
    expect(response.statusCode, 200);
    expect(utf8.decode(response.body), 'no content');
    expect(response.headers['x-sealed'], 'true');
  });

  test('a response without content', () async {
    final response = await client().get(Uri.parse('$origin/sealed/empty'));
    expect(response.statusCode, 204);
    expect(response.body, isEmpty);
  });

  test('signing only', () async {
    final response = await client(
      seal: false,
    ).post(Uri.parse('$origin/plain/echo'), utf8Bytes('in the clear'));
    expect(utf8.decode(response.body), 'in the clear');
    expect(response.headers['x-sealed'], 'false');
  });

  test('other methods and a large content', () async {
    final content = Uint8List.fromList(
      List.generate(100000, (i) => i * 7 & 0xff),
    );
    for (final method in ['PUT', 'PATCH', 'DELETE']) {
      final response = await client().send(
        PqRequest(method, Uri.parse('$origin/sealed/echo'), body: content),
      );
      expect(response.headers['x-method'], method);
      expect(response.body, content);
    }
  });

  group('a request is rejected by the server when', () {
    Future<void> expectStatus(
      PqRequest Function(PqRequest request) meddle,
      int status,
    ) => expectLater(
      client(transport: MeddlingTransport(onRequest: meddle)).post(
        Uri.parse('$origin/sealed/echo?id=7'),
        utf8Bytes('{"item":42}'),
        headers: {'x-trace': 'abc'},
      ),
      throwsA(
        isA<PqException>()
            .having((e) => e.reason, 'reason', PqFailure.missingSignature)
            .having((e) => e.message, 'message', contains('status $status')),
      ),
    );

    test('the method was changed', () async {
      await expectStatus((r) => alterRequest(r, method: 'PUT'), 401);
    });

    test('the path was changed', () async {
      await expectStatus(
        (r) => alterRequest(r, uri: Uri.parse('$origin/sealed/admin?id=7')),
        401,
      );
    });

    test('the content was changed', () async {
      await expectStatus((r) {
        final body = Uint8List.fromList(r.body);
        body[body.length ~/ 2] ^= 1;
        return alterRequest(r, body: body);
      }, 400);
    });

    test('a signed header field was changed', () async {
      await expectStatus(
        (r) => alterRequest(r, headers: {'x-trace': 'abd'}),
        401,
      );
    });

    test('the signature was removed', () async {
      await expectStatus(
        (r) => alterRequest(
          r,
          headers: {'signature': null, 'signature-input': null},
        ),
        401,
      );
    });

    test('it is sent a second time', () async {
      PqRequest? recorded;
      final sender = client(
        transport: MeddlingTransport(
          onRequest: (request) => recorded ??= request,
        ),
      );
      final uri = Uri.parse('$origin/sealed/echo');
      expect((await sender.post(uri, utf8Bytes('pay 10'))).statusCode, 200);
      // The transport sends the recorded request in place of the new one.
      await expectLater(
        sender.post(uri, utf8Bytes('pay 10')),
        throwsA(
          isA<PqException>().having(
            (e) => e.message,
            'message',
            contains('status 401'),
          ),
        ),
      );
    });

    test('it is signed with the wrong key', () async {
      await expectLater(
        newClient(
          signingKey: strangerKey,
          clock: DateTime.now,
        ).get(Uri.parse('$origin/sealed/list')),
        rejectsWith(PqFailure.missingSignature),
      );
    });

    test('it is not sealed and the server requires sealing', () async {
      await expectLater(
        client(seal: false).get(Uri.parse('$origin/sealed/list')),
        rejectsWith(PqFailure.missingSignature),
      );
    });
  });

  group('a response is rejected by the client when', () {
    Future<void> expectRejected(
      PqResponse Function(PqResponse response) meddle,
      PqFailure reason,
    ) => expectLater(
      client(
        transport: MeddlingTransport(onResponse: meddle),
      ).post(Uri.parse('$origin/sealed/echo'), utf8Bytes('{"item":42}')),
      rejectsWith(reason),
    );

    test('the status code was changed', () async {
      await expectRejected(
        (r) => alterResponse(r, statusCode: 201),
        PqFailure.invalidSignature,
      );
    });

    test('the content was changed', () async {
      await expectRejected((r) {
        final body = Uint8List.fromList(r.body);
        body[0] ^= 1;
        return alterResponse(r, body: body);
      }, PqFailure.digestMismatch);
    });

    test('a signed header field was changed', () async {
      await expectRejected(
        (r) => alterResponse(r, headers: {'x-key': 'client-2'}),
        PqFailure.invalidSignature,
      );
    });

    test('the signature was removed', () async {
      await expectRejected(
        (r) => alterResponse(r, headers: {'signature': null}),
        PqFailure.missingSignature,
      );
    });
  });

  group('PqFetchTransport', () {
    test('treats a redirect as a failure', () async {
      await expectLater(
        client().get(Uri.parse('$origin/redirect')),
        rejectsWith(PqFailure.transport),
      );
    });

    test('reports a connection that fails', () async {
      await expectLater(
        client().get(Uri.parse('http://127.0.0.1:9/')),
        throwsA(
          isA<PqException>()
              .having((e) => e.reason, 'reason', PqFailure.transport)
              .having((e) => e.cause, 'cause', isNotNull),
        ),
      );
    });

    test('refuses a response that is too long', () async {
      final sender = client(
        transport: PqFetchTransport(maxResponseLength: 100),
      );
      await expectLater(
        sender.post(Uri.parse('$origin/sealed/echo'), Uint8List(500)),
        rejectsWith(PqFailure.transport),
      );
    });

    test('refuses a request that a browser would change', () async {
      final sender = client();
      await expectLater(
        sender.get(Uri.parse('$origin/sealed/list'), headers: {'cookie': 'a'}),
        throwsArgumentError,
      );
      await expectLater(
        sender.send(PqRequest('get', Uri.parse('$origin/sealed/list'))),
        throwsArgumentError,
      );
      sender.close();
    });
  });
}
