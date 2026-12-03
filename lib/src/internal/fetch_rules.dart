// What `fetch` in a browser changes or refuses in a request, from the
// Fetch standard (https://fetch.spec.whatwg.org/, read on 2026-12-03):
// "forbidden request-header", "forbidden method" and "normalize a method".
//
// A browser drops a forbidden header without an error and rewrites the
// case of some methods. Both would leave a request whose signature no
// longer matches, so the web transport refuses such a request before it
// is sent.

import '../message.dart';

const Set<String> _forbiddenHeaders = {
  'accept-charset',
  'accept-encoding',
  'access-control-request-headers',
  'access-control-request-method',
  'connection',
  'content-length',
  'cookie',
  'cookie2',
  'date',
  'dnt',
  'expect',
  'host',
  'keep-alive',
  'origin',
  'referer',
  'set-cookie',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'via',
  // The standard forbids these three only for some values. Here they are
  // refused for every value.
  'x-http-method',
  'x-http-method-override',
  'x-method-override',
};

const Set<String> _forbiddenMethods = {'CONNECT', 'TRACE', 'TRACK'};

const Set<String> _normalizedMethods = {
  'DELETE',
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PUT',
};

/// Says why `fetch` cannot send the protected request [request] as it is,
/// or returns `null` if it can.
String? fetchProblem(PqRequest request) {
  final method = request.method;
  final upper = method.toUpperCase();
  if (_forbiddenMethods.contains(upper)) {
    return 'A browser does not send the method $method.';
  }
  if (_normalizedMethods.contains(upper) && method != upper) {
    return 'A browser sends the method $method as $upper. Write it in '
        'uppercase.';
  }
  if ((method == 'GET' || method == 'HEAD') && request.body.isNotEmpty) {
    return 'A browser does not send content with the method $method.';
  }
  for (final name in request.headers.keys) {
    if (_forbiddenHeaders.contains(name) ||
        name.startsWith('proxy-') ||
        name.startsWith('sec-')) {
      return 'A browser does not let a page set the header field $name.';
    }
  }
  return null;
}
