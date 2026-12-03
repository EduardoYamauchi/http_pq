import 'transport.dart';

/// Used on a platform that has neither `dart:io` nor `dart:js_interop`.
PqTransport createTransport() => throw UnsupportedError(
  'This platform has no HTTP client that package http_pq knows. '
  'Pass a PqTransport of your own to PqClient.',
);
