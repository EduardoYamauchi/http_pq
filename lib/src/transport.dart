import 'errors.dart';
import 'message.dart';
import 'transport_stub.dart'
    if (dart.library.io) 'transport_io.dart'
    if (dart.library.js_interop) 'transport_web.dart';

/// Performs one HTTP exchange for a [PqClient].
///
/// Implement this interface to send protected requests with an HTTP client
/// of your own. An implementation must send the method, the address, the
/// header fields and the content of the request as they are, must not
/// follow redirects, and must return the response as it arrived: every
/// header field, and the content before any decompression.
///
/// The transport is not trusted. Whatever it returns is verified.
abstract interface class PqTransport {
  /// Creates the transport of the platform: `HttpClient` of `dart:io`
  /// where that library exists, `fetch` in a browser.
  ///
  /// Throws [UnsupportedError] on a platform that has neither.
  factory PqTransport() => createTransport();

  /// Sends [request] and returns the response.
  ///
  /// Throws [PqException] with [PqFailure.transport] if the exchange
  /// fails.
  Future<PqResponse> send(PqRequest request);

  /// Releases the resources of the transport.
  void close();
}
