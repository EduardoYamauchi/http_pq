// The http_pq exchange over HTTP/2.
//
// `HttpClient` and `HttpServer` of `dart:io` speak HTTP/1.1, so the tests
// of the package itself never see HTTP/2. This check carries the same
// messages over HTTP/2 with `package:http2`: a `PqTransport` on a client
// connection, and a server that hands each stream to `PqServer`.
//
// The connection is HTTP/2 over a plain socket on the loopback interface,
// started with prior knowledge. A deployment negotiates it inside TLS.
// The frames and the header compression are the same in both cases.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http2/transport.dart';
import 'package:http_pq/http_pq.dart';
import 'package:test/test.dart';

/// A [PqTransport] on one HTTP/2 connection.
final class Http2Transport implements PqTransport {
  Http2Transport(this._connection, {this.rewritePath});

  final ClientTransportConnection _connection;

  /// Lets a test change the path after the request was signed.
  final String Function(String path)? rewritePath;

  @override
  Future<PqResponse> send(PqRequest request) async {
    final uri = request.uri;
    final path =
        '${uri.path.isEmpty ? '/' : uri.path}'
        '${uri.hasQuery ? '?${uri.query}' : ''}';
    final stream = _connection.makeRequest([
      Header.ascii(':method', request.method),
      Header.ascii(':scheme', uri.scheme),
      Header.ascii(':authority', uri.authority),
      Header.ascii(':path', rewritePath?.call(path) ?? path),
      for (final MapEntry(:key, :value) in request.headers.entries)
        Header.ascii(key.toLowerCase(), value),
    ], endStream: request.body.isEmpty);
    if (request.body.isNotEmpty) {
      stream.sendData(request.body, endStream: true);
    }

    var statusCode = 0;
    final headers = <String, String>{};
    final body = BytesBuilder(copy: false);
    await for (final message in stream.incomingMessages) {
      if (message is HeadersStreamMessage) {
        for (final header in message.headers) {
          final name = ascii.decode(header.name);
          final value = ascii.decode(header.value);
          if (name == ':status') {
            statusCode = int.parse(value);
          } else {
            headers[name] = value;
          }
        }
      } else if (message is DataStreamMessage) {
        body.add(message.bytes);
      }
    }
    return PqResponse(statusCode, headers: headers, body: body.takeBytes());
  }

  @override
  void close() => unawaited(_connection.finish());
}

void main() {
  final clientKey = PqSigningKey.generate();
  final serverKey = PqSigningKey.generate();
  final sealingKey = PqSealingKey.generate();

  late ServerSocket listener;
  late String origin;
  late List<PqException> rejections;
  late List<Map<String, String>> seenHeaders;

  /// Reads one request from [stream], gives it to [server] and answers.
  Future<void> answer(ServerTransportStream stream, PqServer server) async {
    final pseudo = <String, String>{};
    final headers = <String, String>{};
    final body = BytesBuilder(copy: false);
    await for (final message in stream.incomingMessages) {
      if (message is HeadersStreamMessage) {
        for (final header in message.headers) {
          final name = ascii.decode(header.name);
          (name.startsWith(':') ? pseudo : headers)[name] = ascii.decode(
            header.value,
          );
        }
      } else if (message is DataStreamMessage) {
        body.add(message.bytes);
      }
    }
    seenHeaders.add(headers);

    PqResponse wire;
    try {
      final accepted = await server.open(
        PqRequest(
          pseudo[':method'] ?? '',
          // HTTP/2 tells the server the scheme and the authority, so the
          // address the client signed can be rebuilt from the request.
          Uri.parse(
            '${pseudo[':scheme']}://${pseudo[':authority']}${pseudo[':path']}',
          ),
          headers: headers,
          body: body.takeBytes(),
        ),
      );
      final content = accepted.request.body;
      wire = accepted.respond(
        PqResponse(
          200,
          headers: {'content-type': 'text/plain', 'x-key': accepted.keyId},
          body: content.isEmpty ? utf8.encode('no content') : content,
        ),
      );
    } on PqException catch (rejection) {
      rejections.add(rejection);
      wire = PqResponse(400);
    }
    stream.sendHeaders([
      Header.ascii(':status', '${wire.statusCode}'),
      for (final MapEntry(:key, :value) in wire.headers.entries)
        Header.ascii(key.toLowerCase(), value),
    ]);
    // The content and the end of the stream go in two steps. With
    // package:http2 2.3.1, content larger than the flow control window of
    // 65,535 bytes never arrived when one call carried both.
    if (wire.body.isNotEmpty) stream.sendData(wire.body);
    await stream.outgoingMessages.close();
  }

  setUp(() async {
    rejections = [];
    seenHeaders = [];
    final server = PqServer(
      signingKey: serverKey,
      keyId: 'server-1',
      clientKeys: {'client-1': clientKey.publicKey},
      sealingKeys: {0: sealingKey},
    );
    listener = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    origin = 'http://127.0.0.1:${listener.port}';
    listener.listen((socket) {
      ServerTransportConnection.viaSocket(
        socket,
      ).incomingStreams.listen((stream) => unawaited(answer(stream, server)));
    });
  });

  tearDown(() => listener.close());

  Future<PqClient> connect({String Function(String path)? rewritePath}) async {
    final socket = await Socket.connect(
      InternetAddress.loopbackIPv4,
      listener.port,
    );
    final client = PqClient(
      signingKey: clientKey,
      keyId: 'client-1',
      serverPublicKey: serverKey.publicKey,
      serverSealingPublicKey: sealingKey.publicKey,
      transport: Http2Transport(
        ClientTransportConnection.viaSocket(socket),
        rewritePath: rewritePath,
      ),
    );
    addTearDown(client.close);
    return client;
  }

  test('a sealed POST and its sealed response', () async {
    final client = await connect();
    final response = await client.post(
      Uri.parse('$origin/orders?id=7'),
      utf8.encode('{"item":42}'),
      headers: {'content-type': 'application/json'},
    );

    expect(response.statusCode, 200);
    expect(utf8.decode(response.body), '{"item":42}');
    expect(response.headers['x-key'], 'client-1');
    expect(rejections, isEmpty);
    // The signature travelled as one field of about 6 kB.
    expect(seenHeaders.single['signature'], hasLength(greaterThan(6000)));
  });

  test('a sealed GET, whose sealed part travels in a field', () async {
    final client = await connect();
    final response = await client.get(Uri.parse('$origin/orders'));

    expect(response.statusCode, 200);
    expect(utf8.decode(response.body), 'no content');
    expect(rejections, isEmpty);
    expect(
      seenHeaders.single['http-pq-encapsulation'],
      hasLength(greaterThan(2000)),
    );
  });

  test(
    'content of 256 kB, which is larger than a flow control window',
    () async {
      final client = await connect();
      final content = Uint8List.fromList(
        List.generate(256 * 1024, (i) => (i * 31) & 0xff),
      );
      final response = await client.post(
        Uri.parse('$origin/upload'),
        content,
        headers: {'content-type': 'application/octet-stream'},
      );

      expect(response.statusCode, 200);
      expect(response.body, content);
      expect(rejections, isEmpty);
    },
  );

  test('eight exchanges at once on one connection', () async {
    final client = await connect();
    final responses = await Future.wait([
      for (var i = 0; i < 8; i++)
        client.post(
          Uri.parse('$origin/orders?id=$i'),
          utf8.encode('{"item":$i}'),
          headers: {'content-type': 'application/json'},
        ),
    ]);

    expect(
      [for (final response in responses) utf8.decode(response.body)],
      [for (var i = 0; i < 8; i++) '{"item":$i}'],
    );
    expect(rejections, isEmpty);
  });

  test('a path changed after signing is rejected', () async {
    final client = await connect(rewritePath: (path) => '/other$path');

    await expectLater(
      client.post(
        Uri.parse('$origin/orders'),
        utf8.encode('{"item":42}'),
        headers: {'content-type': 'application/json'},
      ),
      throwsA(
        isA<PqException>().having(
          (e) => e.reason,
          'reason',
          PqFailure.missingSignature,
        ),
      ),
    );
    expect(rejections.single.reason, PqFailure.invalidSignature);
  });

  test('curl reaches the server over HTTP/2', () async {
    final ProcessResult result;
    try {
      result = await Process.run('curl', [
        '--silent',
        '--output',
        Platform.isWindows ? 'NUL' : '/dev/null',
        '--write-out',
        '%{http_version} %{http_code}',
        '--http2-prior-knowledge',
        '$origin/orders',
      ]);
    } on ProcessException {
      markTestSkipped('needs the curl command line tool');
      return;
    }
    if (result.exitCode != 0) {
      markTestSkipped('this curl has no HTTP/2 with prior knowledge');
      return;
    }
    // An implementation of HTTP/2 other than package:http2 gets the
    // rejection of a request without a signature.
    expect(result.stdout, '2 400');
    expect(rejections.single.reason, PqFailure.missingSignature);
  });
}
