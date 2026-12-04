// A client and a server exchange protected messages over a real socket on
// the loopback interface: PqClient with the dart:io transport on one side,
// HttpServer with PqHttpAdapter on the other.

@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/io.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';

/// A transport that lets a test play the attacker in the middle: it can
/// change the request before it is sent and the response before it is
/// returned.
final class MeddlingTransport implements PqTransport {
  MeddlingTransport({this.onRequest, this.onResponse});

  final PqRequest Function(PqRequest request)? onRequest;
  final PqResponse Function(PqResponse response)? onResponse;
  final PqTransport _inner = PqTransport();

  /// The requests as they went on the wire.
  final List<PqRequest> sent = [];

  @override
  Future<PqResponse> send(PqRequest request) async {
    final outgoing = onRequest?.call(request) ?? request;
    sent.add(outgoing);
    final response = await _inner.send(outgoing);
    return onResponse?.call(response) ?? response;
  }

  @override
  void close() => _inner.close();
}

void main() {
  late HttpServer httpServer;
  late String origin;
  late List<PqException> rejections;
  late List<Object> handlerErrors;
  late List<HttpHeaders> seenHeaders;

  /// Serves requests until the test ends. The handler echoes the request.
  Future<void> serve({
    bool seal = true,
    int maxContentLength = 1024 * 1024,
  }) async {
    httpServer = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    origin = 'http://127.0.0.1:${httpServer.port}';
    rejections = [];
    handlerErrors = [];
    seenHeaders = [];
    final adapter = PqHttpAdapter(
      newServer(seal: seal, clock: DateTime.now),
      origin: origin,
      maxContentLength: maxContentLength,
      onRejected: rejections.add,
      onError: (error, _) => handlerErrors.add(error),
    );
    httpServer.listen((request) async {
      seenHeaders.add(request.headers);
      if (request.uri.path == '/redirect') {
        // A redirect that this package did not sign.
        request.response
          ..statusCode = HttpStatus.found
          ..headers.set('location', '$origin/echo');
        await request.response.close();
        return;
      }
      await adapter.handle(request, (accepted) {
        final incoming = accepted.request;
        if (incoming.uri.path == '/fail') throw StateError('handler failed');
        if (incoming.uri.path == '/empty') return PqResponse(204);
        return PqResponse(
          200,
          headers: {
            'content-type': incoming.headers['content-type'] ?? 'text/plain',
            'x-method': incoming.method,
            'x-query': incoming.uri.query,
            'x-key': accepted.keyId,
            'x-sealed': '${accepted.sealed}',
          },
          body: incoming.body.isEmpty ? utf8Bytes('no content') : incoming.body,
        );
      });
    });
    addTearDown(() => httpServer.close(force: true));
  }

  PqClient client({
    bool seal = true,
    PqSigningKey? signingKey,
    PqTransport? transport,
  }) {
    final client = newClient(
      seal: seal,
      signingKey: signingKey,
      transport: transport,
      clock: DateTime.now,
    );
    addTearDown(client.close);
    return client;
  }

  group('round trip', () {
    test('a sealed POST and its sealed response', () async {
      await serve();
      final transport = MeddlingTransport();
      final response = await client(transport: transport).post(
        Uri.parse('$origin/echo?a=1&b=two'),
        utf8Bytes('{"item":42}'),
        headers: {'Content-Type': 'application/json'},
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
      // Neither direction carried the content in the clear.
      final wire = transport.sent.single;
      expect(
        utf8.decode(wire.body, allowMalformed: true),
        isNot(contains('item')),
      );
      expect(rejections, isEmpty);
    });

    test('a sealed GET', () async {
      await serve();
      final response = await client().get(
        Uri.parse('$origin/list'),
        headers: {'accept': 'text/plain'},
      );
      expect(response.statusCode, 200);
      expect(utf8.decode(response.body), 'no content');
      expect(response.headers['x-method'], 'GET');
      expect(response.headers['x-sealed'], 'true');
    });

    test('a response without content', () async {
      await serve();
      final response = await client().get(Uri.parse('$origin/empty'));
      expect(response.statusCode, 204);
      expect(response.body, isEmpty);
      expect(response.headers, isEmpty);
    });

    test('signing only', () async {
      await serve(seal: false);
      final transport = MeddlingTransport();
      final response = await client(
        seal: false,
        transport: transport,
      ).post(Uri.parse('$origin/echo'), utf8Bytes('in the clear'));
      expect(utf8.decode(response.body), 'in the clear');
      expect(response.headers['x-sealed'], 'false');
      expect(utf8.decode(transport.sent.single.body), 'in the clear');
    });

    test('other methods and a large content', () async {
      await serve();
      final content = Uint8List.fromList(
        List.generate(300000, (i) => i * 7 & 0xff),
      );
      for (final method in ['PUT', 'PATCH', 'DELETE']) {
        final response = await client().send(
          PqRequest(method, Uri.parse('$origin/echo'), body: content),
        );
        expect(response.headers['x-method'], method);
        expect(response.body, content);
      }
    });

    test('several requests at once', () async {
      await serve();
      final sender = client();
      final responses = await Future.wait([
        for (var i = 0; i < 8; i++)
          sender.post(Uri.parse('$origin/echo?n=$i'), utf8Bytes('request $i')),
      ]);
      for (var i = 0; i < 8; i++) {
        expect(utf8.decode(responses[i].body), 'request $i');
        expect(responses[i].headers['x-query'], 'n=$i');
      }
    });

    test('the transport does not ask for a compressed response', () async {
      await serve();
      await client().get(Uri.parse('$origin/list'));
      expect(seenHeaders.single['accept-encoding'], isNull);
    });

    test('a handler that throws gives a signed 500', () async {
      await serve();
      final response = await client().get(Uri.parse('$origin/fail'));
      expect(response.statusCode, 500);
      expect(response.body, isEmpty);
      expect(handlerErrors.single, isStateError);
    });
  });

  group('over the wire, a request is rejected when', () {
    Future<void> expectRejected(
      PqRequest Function(PqRequest request) meddle,
      PqFailure reason,
      int status,
    ) async {
      await serve();
      final sender = client(transport: MeddlingTransport(onRequest: meddle));
      await expectLater(
        sender.post(
          Uri.parse('$origin/echo?id=7'),
          utf8Bytes('{"item":42}'),
          headers: {'x-trace': 'abc'},
        ),
        throwsA(
          isA<PqException>()
              .having((e) => e.reason, 'reason', PqFailure.missingSignature)
              .having((e) => e.message, 'message', contains('status $status')),
        ),
      );
      expect(rejections.single.reason, reason);
    }

    test('the method was changed', () async {
      await expectRejected(
        (request) => alterRequest(request, method: 'PUT'),
        PqFailure.invalidSignature,
        401,
      );
    });

    test('the path was changed', () async {
      await expectRejected(
        (request) =>
            alterRequest(request, uri: Uri.parse('$origin/admin?id=7')),
        PqFailure.invalidSignature,
        401,
      );
    });

    test('the query was changed', () async {
      await expectRejected(
        (request) => alterRequest(request, uri: Uri.parse('$origin/echo?id=8')),
        PqFailure.invalidSignature,
        401,
      );
    });

    test('the content was changed', () async {
      await expectRejected(
        (request) {
          final body = Uint8List.fromList(request.body);
          body[body.length ~/ 2] ^= 1;
          return alterRequest(request, body: body);
        },
        PqFailure.digestMismatch,
        400,
      );
    });

    test('the digest was changed', () async {
      await expectRejected(
        (request) => alterRequest(
          request,
          headers: {
            'content-digest': request.headers['content-digest']!.replaceRange(
              10,
              11,
              request.headers['content-digest']![10] == 'A' ? 'B' : 'A',
            ),
          },
        ),
        PqFailure.invalidSignature,
        401,
      );
    });

    test('the signature was changed', () async {
      await expectRejected(
        (request) => alterRequest(
          request,
          headers: {
            'signature': request.headers['signature']!.replaceRange(
              100,
              101,
              request.headers['signature']![100] == 'A' ? 'B' : 'A',
            ),
          },
        ),
        PqFailure.invalidSignature,
        401,
      );
    });

    test('a signed header field was changed', () async {
      await expectRejected(
        (request) => alterRequest(request, headers: {'x-trace': 'abd'}),
        PqFailure.invalidSignature,
        401,
      );
    });

    test('the signature was removed', () async {
      await expectRejected(
        (request) => alterRequest(
          request,
          headers: {'signature': null, 'signature-input': null},
        ),
        PqFailure.missingSignature,
        401,
      );
    });

    test('it has expired', () async {
      await serve();
      // The clock of this client is three minutes slow.
      final sender = newClient(
        clock: () => DateTime.now().subtract(const Duration(minutes: 3)),
      );
      addTearDown(sender.close);
      await expectLater(
        sender.get(Uri.parse('$origin/list')),
        rejectsWith(PqFailure.missingSignature),
      );
      expect(rejections.single.reason, PqFailure.outsideTimeWindow);
    });

    test('it is sent a second time', () async {
      await serve();
      final transport = MeddlingTransport();
      final sender = client(transport: transport);
      await sender.post(Uri.parse('$origin/echo'), utf8Bytes('pay 10'));
      // The attacker recorded the request and sends it again.
      final replayed = await PqIoTransport().send(transport.sent.single);
      expect(replayed.statusCode, 401);
      expect(replayed.headers.containsKey('signature'), isFalse);
      expect(rejections.single.reason, PqFailure.replayed);
    });

    test('it is signed with the wrong key', () async {
      await serve();
      await expectLater(
        client(signingKey: strangerKey).get(Uri.parse('$origin/list')),
        rejectsWith(PqFailure.missingSignature),
      );
      expect(rejections.single.reason, PqFailure.invalidSignature);
    });

    test('it is not sealed and the server requires sealing', () async {
      await serve();
      await expectLater(
        client(seal: false).get(Uri.parse('$origin/list')),
        rejectsWith(PqFailure.missingSignature),
      );
      expect(rejections.single.reason, PqFailure.sealingRequired);
    });

    test('it is an ordinary request without protection', () async {
      await serve();
      final plain = HttpClient();
      addTearDown(plain.close);
      final request = await plain.postUrl(Uri.parse('$origin/echo'));
      request.write('hello');
      final response = await request.close();
      expect(response.statusCode, 401);
      expect(await response.toList(), isEmpty);
      expect(rejections.single.reason, PqFailure.missingSignature);
    });

    test('its content is too long', () async {
      await serve(maxContentLength: 4000);
      await expectLater(
        client().post(Uri.parse('$origin/echo'), Uint8List(5000)),
        throwsA(
          isA<PqException>().having(
            (e) => e.message,
            'message',
            contains('status 413'),
          ),
        ),
      );
      expect(rejections.single.reason, PqFailure.transport);
    });

    test('its content is too long and its length is not announced', () async {
      await serve(maxContentLength: 4000);
      final plain = HttpClient();
      addTearDown(plain.close);
      final request = await plain.postUrl(Uri.parse('$origin/echo'));
      request.headers.chunkedTransferEncoding = true;
      request.add(Uint8List(3000));
      request.add(Uint8List(3000));
      final response = await request.close();
      expect(response.statusCode, 413);
      await response.drain<void>();
      expect(rejections.single.reason, PqFailure.transport);
    });

    test('its address has a form the adapter does not rebuild', () async {
      await serve();
      // The path starts with two slashes, which reads as an authority.
      await expectLater(
        client().get(Uri.parse('$origin//other.example/list')),
        rejectsWith(PqFailure.missingSignature),
      );
      expect(rejections.single.reason, PqFailure.invalidSignature);
    });
  });

  group('over the wire, a response is rejected when', () {
    Future<void> expectRejected(
      PqResponse Function(PqResponse response) meddle,
      PqFailure reason,
    ) async {
      await serve();
      final sender = client(transport: MeddlingTransport(onResponse: meddle));
      await expectLater(
        sender.post(Uri.parse('$origin/echo'), utf8Bytes('{"item":42}')),
        rejectsWith(reason),
      );
    }

    test('the status code was changed', () async {
      await expectRejected(
        (response) => alterResponse(response, statusCode: 201),
        PqFailure.invalidSignature,
      );
    });

    test('the content was changed', () async {
      await expectRejected((response) {
        final body = Uint8List.fromList(response.body);
        body[0] ^= 1;
        return alterResponse(response, body: body);
      }, PqFailure.digestMismatch);
    });

    test('a signed header field was changed', () async {
      await expectRejected(
        (response) => alterResponse(response, headers: {'x-key': 'client-2'}),
        PqFailure.invalidSignature,
      );
    });

    test('the signature was removed', () async {
      await expectRejected(
        (response) => alterResponse(response, headers: {'signature': null}),
        PqFailure.missingSignature,
      );
    });

    test('it is the recorded response to an earlier request', () async {
      await serve();
      PqResponse? recorded;
      final sender = client(
        transport: MeddlingTransport(
          onResponse: (response) {
            final earlier = recorded;
            recorded ??= response;
            return earlier ?? response;
          },
        ),
      );
      final uri = Uri.parse('$origin/echo');
      expect((await sender.post(uri, utf8Bytes('one'))).statusCode, 200);
      await expectLater(
        sender.post(uri, utf8Bytes('one')),
        rejectsWith(PqFailure.invalidSignature),
      );
    });

    test('it is a redirect', () async {
      await serve();
      await expectLater(
        client().get(Uri.parse('$origin/redirect')),
        throwsA(
          isA<PqException>()
              .having((e) => e.reason, 'reason', PqFailure.missingSignature)
              .having((e) => e.message, 'message', contains('status 302')),
        ),
      );
    });
  });

  group('PqIoTransport', () {
    test('reports a connection that fails', () async {
      final socket = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final port = socket.port;
      await socket.close();
      final sender = client();
      await expectLater(
        sender.get(Uri.parse('http://127.0.0.1:$port/')),
        throwsA(
          isA<PqException>()
              .having((e) => e.reason, 'reason', PqFailure.transport)
              .having((e) => e.cause, 'cause', isA<SocketException>())
              .having((e) => '$e', 'toString', startsWith('PqException(')),
        ),
      );
    });

    test('refuses a response that is too long', () async {
      await serve();
      final sender = client(transport: PqIoTransport(maxResponseLength: 100));
      await expectLater(
        sender.post(Uri.parse('$origin/echo'), Uint8List(500)),
        rejectsWith(PqFailure.transport),
      );
      expect(() => PqIoTransport(maxResponseLength: -1), throwsArgumentError);
    });

    test('uses the HttpClient it is given, without decompression', () async {
      await serve();
      final inner = HttpClient();
      expect(inner.autoUncompress, isTrue);
      final transport = PqIoTransport(client: inner);
      expect(inner.autoUncompress, isFalse);
      final response = await client(
        transport: transport,
      ).get(Uri.parse('$origin/list'));
      expect(response.statusCode, 200);
    });

    test('a closed client can send again', () async {
      await serve();
      final sender = client();
      await sender.get(Uri.parse('$origin/list'));
      sender.close();
      sender.close();
      expect((await sender.get(Uri.parse('$origin/list'))).statusCode, 200);
    });
  });

  group('PqHttpAdapter', () {
    test('read and write can be used without handle', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => server.close(force: true));
      final adapter = PqHttpAdapter(
        newServer(clock: DateTime.now),
        origin: 'http://127.0.0.1:${server.port}',
      );
      expect(adapter.server.requireSealing, isTrue);
      expect(adapter.maxContentLength, 1024 * 1024);
      server.listen((request) async {
        final accepted = await adapter.read(request);
        await adapter.write(
          request.response,
          accepted.respond(PqResponse(200, body: accepted.request.body)),
        );
      });
      final response = await client().post(
        Uri.parse('http://127.0.0.1:${server.port}/'),
        utf8Bytes('direct'),
      );
      expect(utf8.decode(response.body), 'direct');
    });

    test('works without callbacks', () async {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => server.close(force: true));
      final adapter = PqHttpAdapter(
        newServer(clock: DateTime.now),
        origin: 'http://127.0.0.1:${server.port}',
      );
      server.listen(
        (request) => adapter.handle(request, (_) => throw StateError('no')),
      );
      final uri = Uri.parse('http://127.0.0.1:${server.port}/');
      expect((await client().get(uri)).statusCode, 500);
      await expectLater(
        client(seal: false).get(uri),
        rejectsWith(PqFailure.missingSignature),
      );
    });

    test('the origin is a scheme and an authority', () {
      final server = newServer();
      for (final origin in [
        'https://api.example',
        'http://localhost:8080',
        'HTTPS://API.example:443',
      ]) {
        expect(PqHttpAdapter(server, origin: origin).server, same(server));
      }
      for (final origin in [
        '',
        'api.example',
        'ftp://api.example',
        'https://',
        'https://api.example/',
        'https://api.example/base',
        'https://api.example?x=1',
        'https://api.example#top',
        'https://user@api.example',
        'https://api.example:port',
      ]) {
        expect(
          () => PqHttpAdapter(server, origin: origin),
          throwsArgumentError,
          reason: origin,
        );
      }
      expect(
        () => PqHttpAdapter(
          server,
          origin: 'https://api.example',
          maxContentLength: -1,
        ),
        throwsArgumentError,
      );
    });
  });
}
