// A client that signs and seals a request and verifies the response.
//
// Start example/server.dart first, then:
//
//   dart run example/client.dart

import 'dart:convert';

import 'package:http_pq/http_pq.dart';

import 'demo_keys.dart';

Future<void> main() async {
  final client = PqClient(
    signingKey: demoClientKey,
    keyId: 'demo-client',
    // The keys of the server, pinned by the application.
    serverPublicKey: demoServerKey.publicKey,
    serverSealingPublicKey: demoSealingKey.publicKey,
  );
  try {
    final response = await client.post(
      Uri.parse('http://localhost:$demoPort/orders'),
      utf8.encode(jsonEncode({'item': 42, 'quantity': 1})),
      headers: {'content-type': 'application/json'},
    );
    // Reaching this line means the response is from the server, belongs
    // to this request and was not changed.
    print('${response.statusCode} ${utf8.decode(response.body)}');
  } on PqException catch (e) {
    print('The exchange was rejected: $e');
  } finally {
    client.close();
  }
}
