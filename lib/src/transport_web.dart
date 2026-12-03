import 'dart:js_interop';
import 'dart:typed_data';

import 'errors.dart';
import 'internal/fetch_rules.dart';
import 'message.dart';
import 'transport.dart';

/// Creates the transport of the web platform.
PqTransport createTransport() => PqFetchTransport();

@JS('fetch')
external JSPromise<_Response> _fetch(JSString resource, _RequestInit options);

extension type _RequestInit._(JSObject _) implements JSObject {
  external factory _RequestInit({
    JSString method,
    _Headers headers,
    JSString redirect,
    JSString cache,
  });

  external set body(JSUint8Array value);
}

@JS('Headers')
extension type _Headers._(JSObject _) implements JSObject {
  external factory _Headers();

  external void append(JSString name, JSString value);

  external void forEach(JSFunction callback);
}

extension type _Response._(JSObject _) implements JSObject {
  external int get status;

  external _Headers get headers;

  external JSPromise<JSArrayBuffer> arrayBuffer();
}

/// A [PqTransport] on `fetch`, for browsers and other JavaScript hosts.
///
/// A redirect is an error, and the response is not taken from the cache
/// of the browser.
///
/// For a request to another origin, the server has to allow it with CORS:
/// it must answer the preflight request, allow the request header fields
/// `signature`, `signature-input`, `content-digest` and
/// `http-pq-encapsulation`, and expose the response header fields
/// `signature`, `signature-input` and `content-digest`, along with every
/// other field the application wants to read.
///
/// A browser decompresses a response before the page sees it. A response
/// that an intermediary compressed therefore fails the digest check.
final class PqFetchTransport implements PqTransport {
  /// Creates the transport.
  ///
  /// A response whose content is longer than [maxResponseLength] bytes is
  /// rejected. The browser has read it into memory by then.
  PqFetchTransport({this.maxResponseLength = 16 * 1024 * 1024});

  /// The longest response content, in bytes, that is accepted.
  final int maxResponseLength;

  @override
  Future<PqResponse> send(PqRequest request) async {
    final problem = fetchProblem(request);
    if (problem != null) throw ArgumentError.value(request, 'request', problem);

    final int status;
    final headers = <String, String>{};
    final Uint8List content;
    try {
      final outgoing = _Headers();
      request.headers.forEach((name, value) {
        outgoing.append(name.toJS, value.toJS);
      });
      final options = _RequestInit(
        method: request.method.toJS,
        headers: outgoing,
        redirect: 'error'.toJS,
        cache: 'no-store'.toJS,
      );
      if (request.body.isNotEmpty) options.body = request.body.toJS;

      final response = await _fetch(
        request.uri.toString().toJS,
        options,
      ).toDart;
      status = response.status;
      response.headers.forEach(
        ((JSString value, JSString name) {
          headers[name.toDart] = value.toDart;
        }).toJS,
      );
      content = (await response.arrayBuffer().toDart).toDart.asUint8List();
    } catch (e) {
      throw PqException(
        PqFailure.transport,
        'The HTTP exchange failed.',
        cause: e,
      );
    }
    if (content.length > maxResponseLength) {
      throw PqException(
        PqFailure.transport,
        'The content of the response is longer than $maxResponseLength '
        'bytes.',
      );
    }
    return PqResponse(status, headers: headers, body: content);
  }

  @override
  void close() {}
}
