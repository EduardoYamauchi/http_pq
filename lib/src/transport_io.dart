import 'dart:io';
import 'dart:typed_data';

import 'errors.dart';
import 'message.dart';
import 'transport.dart';

/// Creates the transport of platforms that have `dart:io`.
PqTransport createTransport() => PqIoTransport();

/// A [PqTransport] on `HttpClient` of `dart:io`.
///
/// It does not follow redirects, does not ask for compressed responses and
/// does not decompress them, so that the response is verified as the
/// server signed it.
final class PqIoTransport implements PqTransport {
  /// Creates the transport.
  ///
  /// [client] is the `HttpClient` to use, for example one with a timeout
  /// or a proxy configured. Its `autoUncompress` is switched off. Without
  /// it a new client is created.
  ///
  /// A response whose content is longer than [maxResponseLength] bytes is
  /// rejected.
  PqIoTransport({HttpClient? client, this.maxResponseLength = 16 * 1024 * 1024})
    : _client = client ?? HttpClient() {
    if (maxResponseLength < 0) {
      throw ArgumentError.value(
        maxResponseLength,
        'maxResponseLength',
        'Must not be negative',
      );
    }
    _client.autoUncompress = false;
  }

  final HttpClient _client;

  /// The longest response content, in bytes, that is accepted.
  final int maxResponseLength;

  @override
  Future<PqResponse> send(PqRequest request) async {
    try {
      final outgoing = await _client.openUrl(request.method, request.uri);
      outgoing.followRedirects = false;
      outgoing.headers.removeAll(HttpHeaders.acceptEncodingHeader);
      request.headers.forEach(outgoing.headers.set);
      outgoing.contentLength = request.body.length;
      outgoing.add(request.body);
      final incoming = await outgoing.close();

      final headers = <String, String>{};
      incoming.headers.forEach((name, values) {
        headers[name] = values.join(', ');
      });
      final content = BytesBuilder(copy: false);
      await for (final chunk in incoming) {
        if (content.length + chunk.length > maxResponseLength) {
          throw PqException(
            PqFailure.transport,
            'The content of the response is longer than '
            '$maxResponseLength bytes.',
          );
        }
        content.add(chunk);
      }
      return PqResponse(
        incoming.statusCode,
        headers: headers,
        body: content.takeBytes(),
      );
    } on IOException catch (e) {
      throw PqException(
        PqFailure.transport,
        'The HTTP exchange failed.',
        cause: e,
      );
    }
  }

  @override
  void close() => _client.close(force: true);
}
