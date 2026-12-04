// What the web transport refuses to hand to `fetch`.

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/src/internal/fetch_rules.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';

void main() {
  PqRequest request(
    String method, {
    Map<String, String>? headers,
    String body = '',
  }) => PqRequest(
    method,
    Uri.parse('https://api.example/'),
    headers: headers,
    body: utf8Bytes(body),
  );

  test('lets ordinary requests through', () {
    expect(fetchProblem(request('GET')), isNull);
    expect(fetchProblem(request('POST', body: 'x')), isNull);
    expect(fetchProblem(request('PATCH', body: 'x')), isNull);
    expect(fetchProblem(request('patch', body: 'x')), isNull);
    expect(
      fetchProblem(
        request(
          'PUT',
          headers: {
            'content-type': 'text/plain',
            'signature': 'pq=:AAAA:',
            'signature-input': 'pq=()',
            'content-digest': 'sha-512=:AAAA:',
            'http-pq-encapsulation': ':AAAA:',
            'authorization': 'Bearer x',
            'x-secret': '1',
          },
          body: 'x',
        ),
      ),
      isNull,
    );
    // The request a client makes for the web is one of them.
    expect(fetchProblem(newClient().protect(jsonRequest()).request), isNull);
  });

  test('refuses methods a browser does not send', () {
    for (final method in ['CONNECT', 'TRACE', 'TRACK', 'trace', 'Connect']) {
      expect(fetchProblem(request(method)), contains(method), reason: method);
    }
  });

  test('refuses methods a browser would rewrite', () {
    for (final method in ['get', 'Post', 'pUT', 'delete', 'head', 'options']) {
      expect(
        fetchProblem(request(method)),
        contains(method.toUpperCase()),
        reason: method,
      );
    }
  });

  test('refuses content with GET and HEAD', () {
    expect(fetchProblem(request('GET', body: 'x')), contains('content'));
    expect(fetchProblem(request('HEAD', body: 'x')), contains('content'));
  });

  test('refuses header fields a browser drops', () {
    for (final name in [
      'Accept-Charset',
      'Accept-Encoding',
      'Access-Control-Request-Headers',
      'Access-Control-Request-Method',
      'Connection',
      'Content-Length',
      'Cookie',
      'Cookie2',
      'Date',
      'DNT',
      'Expect',
      'Host',
      'Keep-Alive',
      'Origin',
      'Referer',
      'Set-Cookie',
      'TE',
      'Trailer',
      'Transfer-Encoding',
      'Upgrade',
      'Via',
      'Proxy-Authorization',
      'Sec-Fetch-Mode',
      'X-HTTP-Method',
      'X-HTTP-Method-Override',
      'X-Method-Override',
    ]) {
      expect(
        fetchProblem(request('GET', headers: {name: 'x'})),
        contains(name.toLowerCase()),
        reason: name,
      );
    }
  });
}
