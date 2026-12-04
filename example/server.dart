// A server that accepts only signed and sealed requests.
//
//   dart run example/server.dart
//
// Then, in another terminal:
//
//   dart run example/client.dart

import 'dart:convert';
import 'dart:io';

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/io.dart';

import 'demo_keys.dart';

Future<void> main() async {
  final server = PqServer(
    signingKey: demoServerKey,
    keyId: 'demo-server',
    // The clients this server accepts, by the name they sign with.
    clientKeys: {'demo-client': demoClientKey.publicKey},
    // With a sealing key, content that is not sealed is rejected.
    sealingKeys: {0: demoSealingKey},
  );
  final adapter = PqHttpAdapter(
    server,
    // The scheme and the authority clients use to reach this server. In
    // production this is the public https address.
    origin: 'http://localhost:$demoPort',
    onRejected: (rejection) => stderr.writeln('Rejected: $rejection'),
    onError: (error, _) => stderr.writeln('Handler failed: $error'),
  );

  final httpServer = await HttpServer.bind(
    InternetAddress.loopbackIPv4,
    demoPort,
  );
  stdout.writeln('Listening on http://localhost:$demoPort');
  await for (final request in httpServer) {
    await adapter.handle(request, (accepted) {
      // The request is verified and opened. accepted.keyId says who sent it.
      final order = jsonDecode(utf8.decode(accepted.request.body));
      stdout.writeln('${accepted.keyId} sent $order');
      return PqResponse(
        200,
        headers: {'content-type': 'application/json'},
        body: utf8.encode(jsonEncode({'received': order, 'status': 'ok'})),
      );
    });
  }
}
