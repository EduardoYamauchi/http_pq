// Protected messages through an intermediary: a reverse proxy in front of
// the server, as a load balancer would be, and a forward proxy on the
// client side.
//
// The proxy of these tests is written here with `dart:io`. It ends the
// client's connection and builds a new request, so everything a proxy
// usually changes does change: the connection, the `Host` field, the case
// and the order of field names, the framing of the content, and the fields
// a proxy adds. It is not one of the proxies people deploy. None of those
// was run.

@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/io.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';

/// Field names that belong to one connection and are not forwarded
/// (RFC 9110, section 7.6.1), and the ones the proxy sets itself.
const Set<String> _notForwarded = {
  'connection',
  'content-length',
  'host',
  'keep-alive',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
};

/// `content-type` becomes `Content-Type`, as some proxies write names.
String _titleCase(String name) => name
    .split('-')
    .map((part) => part[0].toUpperCase() + part.substring(1))
    .join('-');

/// A proxy that forwards every request to the server it names, or to
/// [upstream] when the request has no absolute address.
final class _Proxy {
  _Proxy._(this._server, this._rewritePath);

  final HttpServer _server;
  final String Function(String path)? _rewritePath;
  final HttpClient _client = HttpClient();

  /// Where a reverse proxy sends its requests.
  Uri? upstream;

  /// The addresses the proxy forwarded to.
  final List<Uri> forwarded = [];

  static Future<_Proxy> start({
    String Function(String path)? rewritePath,
  }) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final proxy = _Proxy._(server, rewritePath);
    server.listen(proxy._forward);
    return proxy;
  }

  String get origin => 'http://127.0.0.1:${_server.port}';

  Future<void> close() async {
    _client.close(force: true);
    await _server.close(force: true);
  }

  Future<void> _forward(HttpRequest incoming) async {
    final path = _rewritePath?.call(incoming.uri.path) ?? incoming.uri.path;
    final base = incoming.uri.hasAuthority ? incoming.uri : upstream!;
    final target = base.replace(
      path: path,
      query: incoming.uri.hasQuery ? incoming.uri.query : null,
    );
    forwarded.add(target);

    final outgoing = await _client.openUrl(incoming.method, target);
    outgoing.followRedirects = false;
    // The field names in reverse order and in another case.
    final names = <String>[];
    incoming.headers.forEach((name, _) => names.add(name));
    for (final name in names.reversed) {
      if (_notForwarded.contains(name)) continue;
      outgoing.headers.set(
        _titleCase(name),
        incoming.headers[name]!.join(', '),
        preserveHeaderCase: true,
      );
    }
    outgoing.headers
      ..set('X-Forwarded-For', '203.0.113.7', preserveHeaderCase: true)
      ..set('X-Forwarded-Proto', 'https', preserveHeaderCase: true)
      ..set('Via', '1.1 test-proxy', preserveHeaderCase: true);
    // No Content-Length: the content goes on in chunks.
    outgoing.contentLength = -1;
    await outgoing.addStream(incoming);
    final answer = await outgoing.close();

    incoming.response.statusCode = answer.statusCode;
    answer.headers.forEach((name, values) {
      if (_notForwarded.contains(name)) return;
      incoming.response.headers.set(
        _titleCase(name),
        values.join(', '),
        preserveHeaderCase: true,
      );
    });
    incoming.response.headers.set('Via', '1.1 test-proxy');
    incoming.response.contentLength = -1;
    await incoming.response.addStream(answer);
    await incoming.response.close();
  }
}

void main() {
  late HttpServer httpServer;
  late List<PqException> rejections;
  late List<HttpHeaders> seenHeaders;

  /// Starts the server. [origin] is the address clients use, which is the
  /// proxy's when there is a reverse proxy.
  Future<void> serve({String? origin}) async {
    httpServer = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    rejections = [];
    seenHeaders = [];
    final adapter = PqHttpAdapter(
      newServer(clock: DateTime.now),
      origin: origin ?? 'http://127.0.0.1:${httpServer.port}',
      onRejected: rejections.add,
    );
    httpServer.listen((request) async {
      seenHeaders.add(request.headers);
      await adapter.handle(request, (accepted) {
        final incoming = accepted.request;
        return PqResponse(
          200,
          headers: {'content-type': 'text/plain', 'x-key': accepted.keyId},
          body: incoming.body.isEmpty ? utf8Bytes('no content') : incoming.body,
        );
      });
    });
    addTearDown(() => httpServer.close(force: true));
  }

  PqClient client({HttpClient? httpClient}) {
    final client = newClient(
      transport: PqIoTransport(client: httpClient),
      clock: DateTime.now,
    );
    addTearDown(client.close);
    return client;
  }

  Matcher rejectsWith(PqFailure reason) =>
      throwsA(isA<PqException>().having((e) => e.reason, 'reason', reason));

  group('behind a reverse proxy', () {
    late _Proxy proxy;

    /// Starts the proxy, then the server, which is told the address of
    /// the proxy, because that is the one clients sign.
    Future<void> start({String Function(String path)? rewritePath}) async {
      proxy = await _Proxy.start(rewritePath: rewritePath);
      addTearDown(proxy.close);
      await serve(origin: proxy.origin);
      proxy.upstream = Uri.parse('http://127.0.0.1:${httpServer.port}');
    }

    test('a sealed POST and its sealed response', () async {
      await start();
      final response = await client().post(
        Uri.parse('${proxy.origin}/orders?id=7'),
        utf8Bytes('{"item":42}'),
        headers: {'content-type': 'application/json'},
      );

      expect(response.statusCode, 200);
      expect(String.fromCharCodes(response.body), '{"item":42}');
      expect(response.headers['x-key'], 'client-1');
      expect(rejections, isEmpty);
      expect(proxy.forwarded.single.port, httpServer.port);

      // The server saw what a proxy changes: its own authority in Host,
      // the fields of the proxy and content without a declared length.
      final seen = seenHeaders.single;
      expect(seen.host, '127.0.0.1');
      expect(seen.port, httpServer.port);
      expect(seen.value('via'), '1.1 test-proxy');
      expect(seen.value('x-forwarded-for'), '203.0.113.7');
      expect(seen.contentLength, -1);
      expect(seen.chunkedTransferEncoding, isTrue);
    });

    test('a sealed GET, whose sealed part travels in a field', () async {
      await start();
      final response = await client().get(Uri.parse('${proxy.origin}/orders'));

      expect(response.statusCode, 200);
      expect(String.fromCharCodes(response.body), 'no content');
      expect(rejections, isEmpty);
      expect(
        seenHeaders.single.value('http-pq-encapsulation'),
        hasLength(greaterThan(2000)),
      );
    });

    test('content of 256 kB', () async {
      await start();
      final content = Uint8List.fromList(
        List.generate(256 * 1024, (i) => (i * 31) & 0xff),
      );
      final response = await client().post(
        Uri.parse('${proxy.origin}/upload'),
        content,
        headers: {'content-type': 'application/octet-stream'},
      );

      expect(response.statusCode, 200);
      expect(response.body, content);
      expect(rejections, isEmpty);
    });

    test('a proxy that rewrites the path breaks the signature', () async {
      await start(rewritePath: (path) => path.replaceFirst('/api', ''));

      await expectLater(
        client().post(
          Uri.parse('${proxy.origin}/api/orders'),
          utf8Bytes('{"item":42}'),
          headers: {'content-type': 'application/json'},
        ),
        // The rejection carries no signature, which is what the client
        // reports.
        rejectsWith(PqFailure.missingSignature),
      );
      expect(proxy.forwarded.single.path, '/orders');
      expect(rejections.single.reason, PqFailure.invalidSignature);
    });
  });

  group('through a forward proxy', () {
    test('a sealed POST and its sealed response', () async {
      await serve();
      final proxy = await _Proxy.start();
      addTearDown(proxy.close);
      final httpClient = HttpClient()
        ..findProxy = (_) => 'PROXY 127.0.0.1:${Uri.parse(proxy.origin).port}';

      final response = await client(httpClient: httpClient).post(
        Uri.parse('http://127.0.0.1:${httpServer.port}/orders?id=7'),
        utf8Bytes('{"item":42}'),
        headers: {'content-type': 'application/json'},
      );

      expect(response.statusCode, 200);
      expect(String.fromCharCodes(response.body), '{"item":42}');
      expect(rejections, isEmpty);
      // The request went through the proxy, not straight to the server.
      expect(proxy.forwarded.single.port, httpServer.port);
      expect(seenHeaders.single.value('via'), '1.1 test-proxy');
    });
  });
}
