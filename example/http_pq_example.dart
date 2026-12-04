// Both sides of one exchange in a single program, without a network, with
// the messages printed as they would travel.
//
//   dart run example/http_pq_example.dart

import 'dart:convert';

import 'package:http_pq/http_pq.dart';

String _short(String text) =>
    text.length <= 96 ? text : '${text.substring(0, 80)}... (${text.length})';

void _printHeaders(Map<String, String> headers) {
  for (final MapEntry(key: name, :value) in headers.entries) {
    print('  $name: ${_short(value)}');
  }
}

Future<void> main() async {
  // Each side generates its keys once and gives the public half to the
  // other side over a channel it trusts.
  final clientKey = PqSigningKey.generate();
  final serverKey = PqSigningKey.generate();
  final sealingKey = PqSealingKey.generate();

  final client = PqClient(
    signingKey: clientKey,
    keyId: 'client-1',
    serverPublicKey: serverKey.publicKey,
    serverSealingPublicKey: sealingKey.publicKey,
  );
  final server = PqServer(
    signingKey: serverKey,
    keyId: 'server-1',
    clientKeys: {'client-1': clientKey.publicKey},
    sealingKeys: {0: sealingKey},
  );

  // The client signs and seals the request.
  final exchange = client.protect(
    PqRequest(
      'POST',
      Uri.parse('https://api.example/orders'),
      headers: {'content-type': 'application/json'},
      body: utf8.encode('{"item":42}'),
    ),
  );
  final wireRequest = exchange.request;
  print('Request on the wire: ${wireRequest.method} ${wireRequest.uri}');
  _printHeaders(wireRequest.headers);
  print('  (${wireRequest.body.length} bytes of sealed content)\n');

  // The server verifies and opens it, then answers.
  final accepted = await server.open(wireRequest);
  print('The server read: ${utf8.decode(accepted.request.body)}');
  print('  signed by ${accepted.keyId}, sealed: ${accepted.sealed}\n');
  final wireResponse = accepted.respond(
    PqResponse(
      201,
      headers: {'content-type': 'application/json'},
      body: utf8.encode('{"order":9}'),
    ),
  );
  print('Response on the wire: ${wireResponse.statusCode}');
  _printHeaders(wireResponse.headers);
  print('  (${wireResponse.body.length} bytes of sealed content)\n');

  // The client verifies and opens the response.
  final response = exchange.open(wireResponse);
  print(
    'The client read: ${response.statusCode} '
    '${utf8.decode(response.body)}',
  );

  // The same request a second time is a replay.
  try {
    await server.open(wireRequest);
  } on PqException catch (e) {
    print('\nSent again: $e');
  }
}
