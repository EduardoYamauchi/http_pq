// Records exchanges in wire format 1 and writes them as Dart source to
// test/vectors/format_1_exchange.dart, the known answers that
// doc/PROTOCOL.md refers to under "The freeze".
//
// Usage:
//
//   dart run tool/record_exchange.dart
//
// The keys come from seeds that are written into the file, so they protect
// nothing. The encapsulation, the nonces and the hedged signatures are
// random, so a second run writes other bytes that are just as valid. The
// recorded file was written once, on 2026-12-04, and is not meant to be
// replaced: it pins what format 1 accepts. Run this tool again only for a
// new format, with a new file name.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';

const String _output = 'test/vectors/format_1_exchange.dart';

Uint8List _seed(int length, int first) =>
    Uint8List.fromList(List.generate(length, (i) => (first + i) & 0xff));

String _hex(List<int> bytes) =>
    bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();

Map<String, Object> _request(PqRequest request) => {
  'method': request.method,
  'uri': request.uri.toString(),
  'headers': request.headers,
  'body': _hex(request.body),
};

Map<String, Object> _response(PqResponse response) => {
  'status': response.statusCode,
  'headers': response.headers,
  'body': _hex(response.body),
};

Future<void> main() async {
  final clientSeed = _seed(PqSigningKey.seedLength, 0x00);
  final serverSeed = _seed(PqSigningKey.seedLength, 0x80);
  final sealingSeed = _seed(PqSealingKey.seedLength, 0xa0);
  final clientKey = PqSigningKey.fromSeed(clientSeed);
  final serverKey = PqSigningKey.fromSeed(serverSeed);
  final sealingKey = PqSealingKey.fromSeed(sealingSeed);
  final time = DateTime.utc(2026, 12, 4, 12);

  PqClient client({required bool seal}) => PqClient(
    signingKey: clientKey,
    keyId: 'client-1',
    serverPublicKey: serverKey.publicKey,
    serverSealingPublicKey: seal ? sealingKey.publicKey : null,
    clock: () => time,
  );
  PqServer server({required bool seal}) => PqServer(
    signingKey: serverKey,
    keyId: 'server-1',
    clientKeys: {'client-1': clientKey.publicKey},
    sealingKeys: seal ? {0: sealingKey} : const {},
    clock: () => time,
  );

  const json = {'content-type': 'application/json'};
  final cases = <(String, bool, PqRequest, PqResponse)>[
    (
      'A sealed POST and its sealed response',
      true,
      PqRequest(
        'POST',
        Uri.parse('https://api.example/orders?id=7'),
        headers: json,
        body: utf8.encode('{"item":42}'),
      ),
      PqResponse(201, headers: json, body: utf8.encode('{"order":1}')),
    ),
    (
      'A sealed GET, whose sealed part travels in a field',
      true,
      PqRequest('GET', Uri.parse('https://api.example/orders/1')),
      PqResponse(200, headers: json, body: utf8.encode('{"item":42}')),
    ),
    (
      'A signed POST and its signed response, not sealed',
      false,
      PqRequest(
        'POST',
        Uri.parse('https://api.example/orders?id=7'),
        headers: json,
        body: utf8.encode('{"item":42}'),
      ),
      PqResponse(201, headers: json, body: utf8.encode('{"order":1}')),
    ),
  ];

  final exchanges = <Map<String, Object>>[];
  for (final (name, seal, request, response) in cases) {
    final exchange = client(seal: seal).protect(request);
    final accepted = await server(seal: seal).open(exchange.request);
    final wireResponse = accepted.respond(response);
    final opened = exchange.open(wireResponse);
    if (_hex(opened.body) != _hex(response.body) ||
        _hex(accepted.request.body) != _hex(request.body)) {
      throw StateError('The exchange "$name" did not round-trip.');
    }
    exchanges.add({
      'name': name,
      'sealed': seal,
      'request': _request(request),
      'wireRequest': _request(exchange.request),
      'response': _response(response),
      'wireResponse': _response(wireResponse),
    });
  }

  final document = const JsonEncoder.withIndent(' ').convert({
    'format': 'http_pq/1',
    'time': time.toIso8601String(),
    'clientKeyId': 'client-1',
    'clientSigningSeed': _hex(clientSeed),
    'serverKeyId': 'server-1',
    'serverSigningSeed': _hex(serverSeed),
    'sealingKeyId': 0,
    'sealingSeed': _hex(sealingSeed),
    'exchanges': exchanges,
  });
  File(_output).writeAsStringSync('''
// Written by tool/record_exchange.dart on ${DateTime.now().toUtc().toIso8601String().substring(0, 10)}. Do not edit by hand, and
// do not write it again: it pins what wire format 1 accepts.
//
// Three exchanges in wire format 1 (doc/PROTOCOL.md), recorded with keys
// that are derived from the seeds below. TEST KEYS: they protect nothing.
// Byte strings are hexadecimal. "request" and "response" are the messages
// of the application, "wireRequest" and "wireResponse" what travelled.

// dart format off
/// The recorded exchanges as JSON text.
const String format1ExchangeJson = r\'\'\'
$document
\'\'\';
''');
  stdout.writeln('Wrote $_output with ${exchanges.length} exchanges.');
}
