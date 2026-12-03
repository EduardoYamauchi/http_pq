/// The parts of package http_pq that need `dart:io`: the adapter for
/// `HttpServer` and the transport on `HttpClient`.
library;

export 'src/io_adapter.dart';
export 'src/transport_io.dart' show PqIoTransport;
