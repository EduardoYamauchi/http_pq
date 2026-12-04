// The cost of the protection: the bytes it adds to a request and to a
// response, the time of each step, and the time of a whole exchange next
// to the same exchange without this package.
//
// Usage:
//
//   dart compile exe tool/benchmark.dart -o /tmp/http_pq_benchmark
//   /tmp/http_pq_benchmark [--json] [--certificate cert.pem --key key.pem]
//
// With a certificate and its private key the exchanges run over HTTPS on
// the loopback interface. Without them they run over plain HTTP. The
// certificate must name the address 127.0.0.1. Create a throwaway one
// outside the repository, for example:
//
//   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
//       -days 1 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
//       -addext extendedKeyUsage=serverAuth \
//       -keyout /tmp/key.pem -out /tmp/cert.pem
//
// On macOS the handshake failed with a certificate that lacked the
// extended key usage.
//
// An ahead-of-time build shows what a release build of an application gets.
// The report gives the median and the 5th and 95th percentiles, because a
// mean hides the pauses of the garbage collector and the spread of ML-DSA
// signing, whose running time varies by design.
//
// The request and the response each carry 1024 bytes of JSON. The keys are
// generated at the start and never leave the process.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/io.dart';

const int _contentLength = 1024;
const Map<String, String> _jsonHeaders = {'content-type': 'application/json'};

/// The timings of one operation, in microseconds.
typedef _Timing = ({
  String name,
  double median,
  double low,
  double high,
  int samples,
});

_Timing _summarize(String name, List<int> samples) {
  samples.sort();
  double percentile(int percent) =>
      samples[(samples.length - 1) * percent ~/ 100].toDouble();
  return (
    name: name,
    median: percentile(50),
    low: percentile(5),
    high: percentile(95),
    samples: samples.length,
  );
}

String _format(double microseconds) => microseconds >= 1000
    ? '${(microseconds / 1000).toStringAsFixed(2)} ms'
    : '${microseconds.toStringAsFixed(0)} us';

/// A JSON document of exactly [_contentLength] bytes.
Uint8List _content() {
  const frame = '{"data":""}';
  final document = jsonEncode({'data': 'x' * (_contentLength - frame.length)});
  return utf8.encode(document);
}

/// The bytes a message takes in HTTP/1.1: its header fields, each as a
/// line with its name, and its content.
int _wireLength(Map<String, String> headers, Uint8List body) {
  var length = body.length;
  for (final MapEntry(:key, :value) in headers.entries) {
    length += key.length + ': '.length + value.length + '\r\n'.length;
  }
  return length;
}

/// One side of the comparison: a client and a server that sign, or that
/// sign and seal.
final class _Mode {
  _Mode(this.name, {required bool seal})
    : _clientKey = PqSigningKey.generate(),
      _serverKey = PqSigningKey.generate(),
      _sealingKey = seal ? PqSealingKey.generate() : null;

  final String name;
  final PqSigningKey _clientKey;
  final PqSigningKey _serverKey;
  final PqSealingKey? _sealingKey;

  PqClient client({PqTransport? transport}) => PqClient(
    signingKey: _clientKey,
    keyId: 'benchmark-client',
    serverPublicKey: _serverKey.publicKey,
    serverSealingPublicKey: _sealingKey?.publicKey,
    transport: transport,
  );

  PqServer server() => PqServer(
    signingKey: _serverKey,
    keyId: 'benchmark-server',
    clientKeys: {'benchmark-client': _clientKey.publicKey},
    sealingKeys: {0: ?_sealingKey},
  );
}

/// Bytes added to a request and to a response, and the time of each of
/// the four steps of an exchange in memory.
Future<({int request, int response, List<_Timing> steps})> _inMemory(
  _Mode mode,
  Uint8List content,
) async {
  final client = mode.client();
  final server = mode.server();
  final uri = Uri.parse('https://api.example/orders');
  PqRequest plainRequest() =>
      PqRequest('POST', uri, headers: _jsonHeaders, body: content);
  PqResponse plainResponse() =>
      PqResponse(200, headers: _jsonHeaders, body: content);

  final plainLength = _wireLength(_jsonHeaders, content);
  var requestLength = 0;
  var responseLength = 0;
  final protect = <int>[];
  final accept = <int>[];
  final respond = <int>[];
  final open = <int>[];
  final total = Stopwatch()..start();
  final step = Stopwatch();
  var rounds = 0;
  while (total.elapsedMilliseconds < 3000 || rounds < 25) {
    step
      ..reset()
      ..start();
    final exchange = client.protect(plainRequest());
    final afterProtect = step.elapsedMicroseconds;
    final accepted = await server.open(exchange.request);
    final afterAccept = step.elapsedMicroseconds;
    final wireResponse = accepted.respond(plainResponse());
    final afterRespond = step.elapsedMicroseconds;
    final opened = exchange.open(wireResponse);
    final afterOpen = step.elapsedMicroseconds;
    if (opened.body.length != content.length) {
      throw StateError('The exchange did not return the content.');
    }
    requestLength = _wireLength(
      exchange.request.headers,
      exchange.request.body,
    );
    responseLength = _wireLength(wireResponse.headers, wireResponse.body);
    // The first rounds warm the code up.
    if (rounds >= 5) {
      protect.add(afterProtect);
      accept.add(afterAccept - afterProtect);
      respond.add(afterRespond - afterAccept);
      open.add(afterOpen - afterRespond);
    }
    rounds++;
  }
  client.close();
  return (
    request: requestLength - plainLength,
    response: responseLength - plainLength,
    steps: [
      _summarize('${mode.name}: client protects the request', protect),
      _summarize('${mode.name}: server verifies and opens it', accept),
      _summarize('${mode.name}: server protects the response', respond),
      _summarize('${mode.name}: client verifies and opens it', open),
    ],
  );
}

/// Times [exchange] call by call for about two seconds.
Future<_Timing> _measure(String name, Future<void> Function() exchange) async {
  for (var i = 0; i < 5; i++) {
    await exchange();
  }
  final samples = <int>[];
  final total = Stopwatch()..start();
  final single = Stopwatch();
  while (total.elapsedMilliseconds < 2000 || samples.length < 20) {
    single
      ..reset()
      ..start();
    await exchange();
    single.stop();
    samples.add(single.elapsedMicroseconds);
  }
  return _summarize(name, samples);
}

String? _option(List<String> arguments, String name) {
  final index = arguments.indexOf(name);
  return index < 0 || index + 1 >= arguments.length
      ? null
      : arguments[index + 1];
}

Future<void> main(List<String> arguments) async {
  final content = _content();
  final certificate = _option(arguments, '--certificate');
  final key = _option(arguments, '--key');
  final secure = certificate != null && key != null;

  final signed = _Mode('Signed', seal: false);
  final sealed = _Mode('Signed and sealed', seal: true);
  final signedInMemory = await _inMemory(signed, content);
  final sealedInMemory = await _inMemory(sealed, content);

  // The same exchange over a socket on the loopback interface.
  final httpServer = secure
      ? await HttpServer.bindSecure(
          InternetAddress.loopbackIPv4,
          0,
          SecurityContext()
            ..useCertificateChain(certificate)
            ..usePrivateKey(key),
        )
      : await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final origin = '${secure ? 'https' : 'http'}://127.0.0.1:${httpServer.port}';
  final adapters = {
    '/signed': PqHttpAdapter(signed.server(), origin: origin),
    '/sealed': PqHttpAdapter(sealed.server(), origin: origin),
  };
  httpServer.listen((request) async {
    final adapter = adapters[request.uri.path];
    if (adapter == null) {
      // The exchange without this package: read the content, answer.
      await request.drain<void>();
      request.response
        ..headers.contentType = ContentType.json
        ..add(content);
      await request.response.close();
      return;
    }
    await adapter.handle(
      request,
      (_) => PqResponse(200, headers: _jsonHeaders, body: content),
    );
  });

  HttpClient newHttpClient() => secure
      ? HttpClient(
          context: SecurityContext(withTrustedRoots: false)
            ..setTrustedCertificates(certificate),
        )
      : HttpClient();

  final plainClient = newHttpClient();
  final signedClient = signed.client(
    transport: PqIoTransport(client: newHttpClient()),
  );
  final sealedClient = sealed.client(
    transport: PqIoTransport(client: newHttpClient()),
  );
  final scheme = secure ? 'HTTPS' : 'HTTP';
  final exchanges = [
    await _measure('Plain $scheme', () async {
      final request = await plainClient.postUrl(Uri.parse('$origin/plain'));
      request.headers.contentType = ContentType.json;
      request.add(content);
      final response = await request.close();
      await response.drain<void>();
    }),
    await _measure('Signed, over $scheme', () async {
      await signedClient.post(
        Uri.parse('$origin/signed'),
        content,
        headers: _jsonHeaders,
      );
    }),
    await _measure('Signed and sealed, over $scheme', () async {
      await sealedClient.post(
        Uri.parse('$origin/sealed'),
        content,
        headers: _jsonHeaders,
      );
    }),
  ];
  plainClient.close(force: true);
  signedClient.close();
  sealedClient.close();
  await httpServer.close(force: true);

  final steps = [...signedInMemory.steps, ...sealedInMemory.steps];
  if (arguments.contains('--json')) {
    Map<String, Object> encode(_Timing timing) => {
      'operation': timing.name,
      'median': timing.median,
      'p5': timing.low,
      'p95': timing.high,
      'samples': timing.samples,
    };
    stdout.writeln(
      const JsonEncoder.withIndent('  ').convert({
        'dart': Platform.version,
        'operatingSystem': Platform.operatingSystemVersion,
        'processors': Platform.numberOfProcessors,
        'contentLength': _contentLength,
        'bytesAdded': {
          'signedRequest': signedInMemory.request,
          'signedResponse': signedInMemory.response,
          'sealedRequest': sealedInMemory.request,
          'sealedResponse': sealedInMemory.response,
        },
        'unit': 'microseconds',
        'steps': steps.map(encode).toList(),
        'exchanges': exchanges.map(encode).toList(),
      }),
    );
    return;
  }

  stdout
    ..writeln('Bytes added to a message with $_contentLength bytes of JSON')
    ..writeln('  signed request             ${signedInMemory.request}')
    ..writeln('  signed response            ${signedInMemory.response}')
    ..writeln('  signed and sealed request  ${sealedInMemory.request}')
    ..writeln('  signed and sealed response ${sealedInMemory.response}')
    ..writeln();
  void table(String heading, List<_Timing> timings) {
    stdout.writeln(
      '${heading.padRight(48)}${'median'.padLeft(11)}'
      '${'p5'.padLeft(11)}${'p95'.padLeft(11)}${'calls'.padLeft(8)}',
    );
    for (final timing in timings) {
      stdout.writeln(
        '${timing.name.padRight(48)}${_format(timing.median).padLeft(11)}'
        '${_format(timing.low).padLeft(11)}'
        '${_format(timing.high).padLeft(11)}'
        '${timing.samples.toString().padLeft(8)}',
      );
    }
    stdout.writeln();
  }

  table('Steps of one exchange, in memory', steps);
  table('One exchange over a loopback socket', exchanges);
}
