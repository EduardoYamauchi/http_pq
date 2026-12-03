/// Post-quantum protection for HTTP requests at the application layer.
///
/// A [PqClient] signs every request with ML-DSA-87 as an HTTP Message
/// Signature (RFC 9421) and can seal its content with HPKE (RFC 9180)
/// using ML-KEM-1024, HKDF-SHA384 and AES-256-GCM. A [PqServer] verifies
/// and opens the request and protects the response the same way.
///
/// TLS is not changed. The connection is the platform's HTTPS, and this
/// package protects the request and the response inside it.
///
/// The adapter for the `HttpServer` of `dart:io` is in
/// `package:http_pq/io.dart`.
library;

import 'src/client.dart';
import 'src/server.dart';

export 'src/client.dart';
export 'src/errors.dart';
export 'src/keys.dart' show PqSealingKey, PqSigningKey;
export 'src/message.dart';
export 'src/nonce_store.dart';
export 'src/server.dart';
export 'src/transport.dart';
