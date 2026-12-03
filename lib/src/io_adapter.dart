import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'errors.dart';
import 'message.dart';
import 'server.dart';

/// Connects a [PqServer] to the `HttpServer` of `dart:io`.
///
/// ```dart
/// final adapter = PqHttpAdapter(server, origin: 'https://api.example');
/// await for (final request in httpServer) {
///   await adapter.handle(request, (accepted) {
///     return PqResponse(200, body: accepted.request.body);
///   });
/// }
/// ```
final class PqHttpAdapter {
  /// Creates an adapter for [server].
  ///
  /// [origin] is the scheme and the authority under which clients reach
  /// this server, for example `https://api.example` or
  /// `http://localhost:8080`. The signature of a request covers its whole
  /// address, and the server learns only the path and the query from the
  /// request line. The origin is configured, and not taken from the `Host`
  /// or a forwarding header field, because an attacker can choose those.
  ///
  /// A request whose content is longer than [maxContentLength] bytes is
  /// rejected.
  ///
  /// [onRejected] is called for every request that [handle] rejects, with
  /// the reason. [onError] is called when the handler given to [handle]
  /// throws.
  ///
  /// Throws [ArgumentError] if [origin] is not an `http` or `https` origin
  /// without a path.
  PqHttpAdapter(
    this.server, {
    required String origin,
    this.maxContentLength = 1024 * 1024,
    this.onRejected,
    this.onError,
  }) : _origin = _checkOrigin(origin) {
    if (maxContentLength < 0) {
      throw ArgumentError.value(
        maxContentLength,
        'maxContentLength',
        'Must not be negative',
      );
    }
  }

  static String _checkOrigin(String origin) {
    final uri = Uri.tryParse(origin);
    if (uri == null ||
        (uri.scheme != 'https' && uri.scheme != 'http') ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        uri.path.isNotEmpty ||
        uri.hasQuery ||
        uri.hasFragment) {
      throw ArgumentError.value(
        origin,
        'origin',
        'Must be a scheme and an authority, such as https://api.example',
      );
    }
    return '${uri.scheme}://${uri.authority}';
  }

  /// The server that verifies the requests and signs the responses.
  final PqServer server;

  final String _origin;

  /// The longest request content, in bytes, that is accepted.
  final int maxContentLength;

  /// Called with the reason for every request that [handle] rejects.
  final void Function(PqException rejection)? onRejected;

  /// Called with the error when the handler given to [handle] throws.
  final void Function(Object error, StackTrace stackTrace)? onError;

  /// Reads [request], then verifies and opens it with [server].
  ///
  /// Throws [PqException] if the request is rejected. The content is too
  /// long with [PqFailure.transport]. Nothing is written to the response
  /// of [request].
  Future<PqAcceptedRequest> read(HttpRequest request) async {
    if (request.contentLength > maxContentLength) throw _tooLong();
    final content = BytesBuilder(copy: false);
    await for (final chunk in request) {
      if (content.length + chunk.length > maxContentLength) throw _tooLong();
      content.add(chunk);
    }

    final headers = <String, String>{};
    request.headers.forEach((name, values) {
      headers[name] = values.join(', ');
    });
    // Only the path and the query of the request line are used. A request
    // line in another form gives an address the client did not sign.
    final target = request.uri;
    final uri = Uri.tryParse(
      '$_origin${target.path.isEmpty ? '/' : target.path}'
      '${target.hasQuery ? '?${target.query}' : ''}',
    );
    if (uri == null) {
      throw const PqException(
        PqFailure.malformedMessage,
        'The request target is not a valid address.',
      );
    }
    return server.open(
      PqRequest(
        request.method,
        uri,
        headers: headers,
        body: content.takeBytes(),
      ),
    );
  }

  PqException _tooLong() => PqException(
    PqFailure.transport,
    'The content of the request is longer than $maxContentLength bytes.',
  );

  /// Writes the protected response [wire], as
  /// [PqAcceptedRequest.respond] returned it, to [target] and closes it.
  Future<void> write(HttpResponse target, PqResponse wire) async {
    target.statusCode = wire.statusCode;
    // HttpResponse starts with a content type of its own.
    target.headers.removeAll(HttpHeaders.contentTypeHeader);
    wire.headers.forEach(target.headers.set);
    target.contentLength = wire.body.length;
    target.add(wire.body);
    await target.close();
  }

  /// Serves one request: verifies and opens it, calls [handler] with the
  /// accepted request, then signs, seals and writes the response that
  /// [handler] returns.
  ///
  /// A rejected request never reaches [handler]. It gets a response
  /// without content and without a signature, whose status code is 401
  /// when the signature is absent, unknown, wrong, expired or replayed,
  /// 413 when the content is too long and 400 otherwise. The reason goes
  /// to [onRejected] and is not sent to the client.
  ///
  /// If [handler] throws, the client gets a signed response with the
  /// status code 500 and the error goes to [onError].
  ///
  /// The returned future completes when the response is written. It does
  /// not complete with an error for a rejected request or a failing
  /// handler.
  Future<void> handle(
    HttpRequest request,
    FutureOr<PqResponse> Function(PqAcceptedRequest accepted) handler,
  ) async {
    final PqAcceptedRequest accepted;
    try {
      accepted = await read(request);
    } on PqException catch (rejection) {
      onRejected?.call(rejection);
      final response = request.response;
      response.statusCode = switch (rejection.reason) {
        PqFailure.missingSignature ||
        PqFailure.insufficientCoverage ||
        PqFailure.unknownKey ||
        PqFailure.invalidSignature ||
        PqFailure.outsideTimeWindow ||
        PqFailure.replayed => HttpStatus.unauthorized,
        PqFailure.transport => HttpStatus.requestEntityTooLarge,
        _ => HttpStatus.badRequest,
      };
      response.contentLength = 0;
      // The rest of a rejected request is not read.
      response.headers.set(HttpHeaders.connectionHeader, 'close');
      await response.close();
      return;
    }

    PqResponse response;
    try {
      response = accepted.respond(await handler(accepted));
    } catch (error, stackTrace) {
      onError?.call(error, stackTrace);
      response = accepted.respond(PqResponse(HttpStatus.internalServerError));
    }
    await write(request.response, response);
  }
}
