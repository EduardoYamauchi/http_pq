// The server side of test/web_client_test.dart. The test runner starts it
// on the Dart VM while the test itself runs in a browser.
//
// The parameter of hybridMain is a StreamChannel of package
// stream_channel. It is left untyped so that the package needs no
// development dependency beyond test and lints.

// ignore_for_file: avoid_dynamic_calls

import 'dart:io';

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/io.dart';

import '../support/fixtures.dart';

/// Starts an HTTP server on the loopback interface and sends its port to
/// the test.
Future<void> hybridMain(dynamic channel) async {
  final httpServer = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final origin = 'http://127.0.0.1:${httpServer.port}';
  // One server that requires sealing and one that does not, told apart by
  // the first path segment.
  final sealing = PqHttpAdapter(newServer(clock: DateTime.now), origin: origin);
  final lenient = PqHttpAdapter(
    newServer(requireSealing: false, clock: DateTime.now),
    origin: origin,
  );

  httpServer.listen((request) async {
    // A browser reads a response from another origin only with these
    // fields. They are not signed, and they do not need to be.
    request.response.headers
      ..set('access-control-allow-origin', '*')
      ..set('access-control-expose-headers', '*');
    if (request.method == 'OPTIONS') {
      request.response
        ..statusCode = HttpStatus.noContent
        ..headers.set('access-control-allow-methods', '*')
        ..headers.set('access-control-allow-headers', '*')
        ..headers.set('access-control-max-age', '600');
      await request.response.close();
      return;
    }
    if (request.uri.path == '/redirect') {
      request.response
        ..statusCode = HttpStatus.found
        ..headers.set('location', '$origin/sealed/echo');
      await request.response.close();
      return;
    }
    final adapter = request.uri.path.startsWith('/plain/') ? lenient : sealing;
    await adapter.handle(request, (accepted) {
      final incoming = accepted.request;
      if (incoming.uri.path.endsWith('/empty')) return PqResponse(204);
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

  channel.sink.add(httpServer.port);
  // The test closes the channel when it is done.
  await channel.stream.drain<void>();
  await httpServer.close(force: true);
}
