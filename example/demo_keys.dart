// DEMO KEYS. NEVER USE THEM FOR ANYTHING REAL.
//
// The client and the server of this example run as two programs, and each
// needs the public keys of the other. A real application generates its
// keys once with PqSigningKey.generate() and PqSealingKey.generate(),
// keeps the seeds secret, and hands the public keys to the other side
// over a channel it trusts. To keep the example to two commands, both
// programs derive their keys from the seeds below, which everybody can
// read.

import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';

Uint8List _demoSeed(int length, int first) =>
    Uint8List.fromList(List.generate(length, (i) => (first + i) & 0xff));

/// Demo signing key of the client. Not secret.
final PqSigningKey demoClientKey = PqSigningKey.fromSeed(_demoSeed(32, 1));

/// Demo signing key of the server. Not secret.
final PqSigningKey demoServerKey = PqSigningKey.fromSeed(_demoSeed(32, 101));

/// Demo sealing key of the server. Not secret.
final PqSealingKey demoSealingKey = PqSealingKey.fromSeed(_demoSeed(64, 151));

/// The port the demo server listens on.
const int demoPort = 8080;
