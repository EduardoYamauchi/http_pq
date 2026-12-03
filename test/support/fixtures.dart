// Keys, clocks and helpers shared by the tests.
//
// TEST KEYS. Every key in this file is derived from a seed that is written
// down here, so it protects nothing. Never use one outside the tests.

import 'dart:convert';
import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/src/internal/signature.dart';
import 'package:http_pq/src/internal/structured_fields.dart';
import 'package:test/test.dart';

Uint8List _seed(int length, int first) =>
    Uint8List.fromList(List.generate(length, (i) => (first + i) & 0xff));

/// Test key of the client known to the server as `client-1`.
final PqSigningKey clientKey = PqSigningKey.fromSeed(_seed(32, 0x00));

/// Test key of a second client, known as `client-2`.
final PqSigningKey secondClientKey = PqSigningKey.fromSeed(_seed(32, 0x20));

/// Test key that no server of the tests knows.
final PqSigningKey strangerKey = PqSigningKey.fromSeed(_seed(32, 0x40));

/// Test key the server signs with.
final PqSigningKey serverKey = PqSigningKey.fromSeed(_seed(32, 0x80));

/// Test key the server opens sealed requests with, under the number 0.
final PqSealingKey sealingKey = PqSealingKey.fromSeed(_seed(64, 0xa0));

/// A second sealing test key, which no server of the tests holds.
final PqSealingKey otherSealingKey = PqSealingKey.fromSeed(_seed(64, 0x10));

/// The moment the tests take place.
final DateTime testTime = DateTime.utc(2026, 12, 3, 12);

/// A clock that tests can move.
final class TestClock {
  /// The current time of this clock.
  DateTime now = testTime;

  /// Reads the clock.
  DateTime call() => now;

  /// Moves the clock forward.
  void advance(Duration duration) => now = now.add(duration);
}

/// A client with the test keys.
PqClient newClient({
  PqSigningKey? signingKey,
  String keyId = 'client-1',
  bool seal = true,
  Uint8List? serverSealingPublicKey,
  int sealingKeyId = 0,
  Duration validity = const Duration(seconds: 60),
  PqTransport? transport,
  DateTime Function()? clock,
}) => PqClient(
  signingKey: signingKey ?? clientKey,
  keyId: keyId,
  serverPublicKey: serverKey.publicKey,
  serverSealingPublicKey:
      serverSealingPublicKey ?? (seal ? sealingKey.publicKey : null),
  sealingKeyId: sealingKeyId,
  validity: validity,
  transport: transport,
  clock: clock ?? () => testTime,
);

/// A server with the test keys.
PqServer newServer({
  bool seal = true,
  bool? requireSealing,
  NonceStore? nonceStore,
  Duration maxValidity = const Duration(minutes: 5),
  DateTime Function()? clock,
}) => PqServer(
  signingKey: serverKey,
  keyId: 'server-1',
  clientKeys: {
    'client-1': clientKey.publicKey,
    'client-2': secondClientKey.publicKey,
  },
  sealingKeys: seal ? {0: sealingKey} : const {},
  requireSealing: requireSealing,
  nonceStore: nonceStore,
  maxValidity: maxValidity,
  clock: clock ?? () => testTime,
);

/// The bytes of [text] in UTF-8.
Uint8List utf8Bytes(String text) => utf8.encode(text);

/// The address most tests send to.
final Uri testUri = Uri.parse('https://api.example/orders?id=7');

/// A POST request with JSON content.
PqRequest jsonRequest([String json = '{"item":42}']) => PqRequest(
  'POST',
  testUri,
  headers: {'content-type': 'application/json', 'x-trace': 'abc'},
  body: utf8Bytes(json),
);

/// A copy of [request] with some parts replaced. [headers] replaces single
/// fields, and a `null` value removes one.
PqRequest alterRequest(
  PqRequest request, {
  String? method,
  Uri? uri,
  Map<String, String?> headers = const {},
  Uint8List? body,
}) => PqRequest(
  method ?? request.method,
  uri ?? request.uri,
  headers: _alter(request.headers, headers),
  body: body ?? request.body,
);

/// A copy of [response] with some parts replaced, as [alterRequest] does.
PqResponse alterResponse(
  PqResponse response, {
  int? statusCode,
  Map<String, String?> headers = const {},
  Uint8List? body,
}) => PqResponse(
  statusCode ?? response.statusCode,
  headers: _alter(response.headers, headers),
  body: body ?? response.body,
);

Map<String, String> _alter(
  Map<String, String> headers,
  Map<String, String?> changes,
) {
  final altered = Map.of(headers);
  changes.forEach((name, value) {
    if (value == null) {
      altered.remove(name);
    } else {
      altered[name] = value;
    }
  });
  return altered;
}

/// The signature parameters of a protected message, parsed from its
/// `Signature-Input` field.
SfInnerList signatureParametersOf(Map<String, String> headers) =>
    parseSfDictionary(headers['signature-input']!)![signatureLabel]!
        as SfInnerList;

/// Signs [request] again with [key], with the covered components and the
/// parameters of its present signature after [change] was applied to them.
///
/// This is how the tests build messages that carry a valid signature and
/// break one rule of the wire format.
PqRequest resignRequest(
  PqRequest request,
  PqSigningKey key, {
  List<SfItem> Function(List<SfItem> covered)? covered,
  void Function(Map<String, SfBareItem> parameters)? change,
}) {
  final present = signatureParametersOf(request.headers);
  final parameters = Map.of(present.parameters);
  change?.call(parameters);
  final list = SfInnerList(
    covered == null ? present.items : covered(present.items),
    parameters,
  );
  final unsigned = alterRequest(
    request,
    headers: {'signature': null, 'signature-input': null},
  );
  final (signatureInput, signature) = signMessage(list, key, request: unsigned);
  return alterRequest(
    unsigned,
    headers: {'signature-input': signatureInput, 'signature': signature},
  );
}

/// Signs [response] to [request] again with [key], as [resignRequest] does
/// for a request.
PqResponse resignResponse(
  PqResponse response,
  PqRequest request,
  PqSigningKey key, {
  List<SfItem> Function(List<SfItem> covered)? covered,
  void Function(Map<String, SfBareItem> parameters)? change,
}) {
  final present = signatureParametersOf(response.headers);
  final parameters = Map.of(present.parameters);
  change?.call(parameters);
  final list = SfInnerList(
    covered == null ? present.items : covered(present.items),
    parameters,
  );
  final unsigned = alterResponse(
    response,
    headers: {'signature': null, 'signature-input': null},
  );
  final (signatureInput, signature) = signMessage(
    list,
    key,
    request: request,
    response: unsigned,
  );
  return alterResponse(
    unsigned,
    headers: {'signature-input': signatureInput, 'signature': signature},
  );
}

/// Matches a [PqException] with the reason [reason].
Matcher rejectsWith(PqFailure reason) =>
    throwsA(isA<PqException>().having((e) => e.reason, 'reason', reason));
