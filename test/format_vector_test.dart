// Known answers for wire format 1: three exchanges that were recorded
// once and must keep opening.
//
// The code that seals and signs draws fresh randomness, so it cannot
// reproduce the recorded bytes. Opening and verifying need none. These
// tests therefore take the recorded messages apart: the server opens the
// request through its public API, and the response is verified and opened
// with the keys the request yields. A change of what format 1 accepts
// fails here.

import 'dart:convert';
import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/src/internal/digest.dart';
import 'package:http_pq/src/internal/sealing.dart';
import 'package:http_pq/src/internal/signature.dart';
import 'package:http_pq/src/internal/structured_fields.dart';
import 'package:http_pq/src/keys.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'vectors/format_1_exchange.dart';

PqRequest _request(Map<String, Object?> json) => PqRequest(
  json['method']! as String,
  Uri.parse(json['uri']! as String),
  headers: (json['headers']! as Map<String, Object?>).cast<String, String>(),
  body: hexDecode(json['body']! as String),
);

PqResponse _response(Map<String, Object?> json) => PqResponse(
  json['status']! as int,
  headers: (json['headers']! as Map<String, Object?>).cast<String, String>(),
  body: hexDecode(json['body']! as String),
);

void main() {
  final vector = jsonDecode(format1ExchangeJson) as Map<String, Object?>;
  final time = DateTime.parse(vector['time']! as String);
  final clientKey = PqSigningKey.fromSeed(
    hexDecode(vector['clientSigningSeed']! as String),
  );
  final serverKey = PqSigningKey.fromSeed(
    hexDecode(vector['serverSigningSeed']! as String),
  );
  final sealingKey = PqSealingKey.fromSeed(
    hexDecode(vector['sealingSeed']! as String),
  );
  final clientKeyId = vector['clientKeyId']! as String;
  final sealingKeyId = vector['sealingKeyId']! as int;
  final exchanges = (vector['exchanges']! as List<Object?>)
      .cast<Map<String, Object?>>();

  PqServer server({required bool seal, DateTime Function()? clock}) => PqServer(
    signingKey: serverKey,
    keyId: vector['serverKeyId']! as String,
    clientKeys: {clientKeyId: clientKey.publicKey},
    sealingKeys: seal ? {sealingKeyId: sealingKey} : const {},
    clock: clock ?? () => time,
  );

  test('the file holds three exchanges of format 1', () {
    expect(vector['format'], 'http_pq/1');
    expect(exchanges, hasLength(3));
    for (final exchange in exchanges) {
      final wire = exchange['wireRequest']! as Map<String, Object?>;
      final headers = wire['headers']! as Map<String, Object?>;
      expect(headers['signature-input'], contains(';tag="http_pq/1"'));
    }
  });

  for (final exchange in exchanges) {
    final name = exchange['name']! as String;
    final sealed = exchange['sealed']! as bool;
    final request = _request(exchange['request']! as Map<String, Object?>);
    final wireRequest = _request(
      exchange['wireRequest']! as Map<String, Object?>,
    );
    final response = _response(exchange['response']! as Map<String, Object?>);
    final wireResponse = _response(
      exchange['wireResponse']! as Map<String, Object?>,
    );

    group(name, () {
      test('the server opens the recorded request', () async {
        final accepted = await server(seal: sealed).open(wireRequest);

        expect(accepted.keyId, clientKeyId);
        expect(accepted.sealed, sealed);
        expect(accepted.request.method, request.method);
        expect(accepted.request.uri, request.uri);
        expect(accepted.request.body, request.body);
        expect(
          accepted.request.headers['content-type'],
          request.headers['content-type'],
        );
      });

      test('the content is sealed on the wire, or not, as recorded', () {
        final plain = utf8.decode(request.body);
        if (sealed) {
          expect(
            wireRequest.headers['content-type'],
            isNot('application/json'),
          );
          if (plain.isNotEmpty) {
            expect(latin1.decode(wireRequest.body), isNot(contains(plain)));
          }
          expect(
            wireResponse.headers['content-type'],
            'application/x.http-pq-res',
          );
        } else {
          expect(wireRequest.body, request.body);
          expect(wireResponse.body, response.body);
        }
      });

      test('the recorded response verifies and opens', () {
        final signature = parseSignature(wireResponse.headers);
        requireCoverage(signature, [
          component('@status'),
          component('content-digest'),
          requestComponent('@method'),
          requestComponent('@target-uri'),
          requestComponent('content-digest'),
          requestSignatureInputComponent(signatureLabel),
        ]);
        verifySignature(
          signature,
          serverKey.publicKey,
          request: wireRequest,
          response: wireResponse,
        );
        verifyContentDigest(
          wireResponse.headers['content-digest'],
          wireResponse.body,
        );
        expect(wireResponse.statusCode, response.statusCode);
        if (!sealed) {
          expect(wireResponse.body, response.body);
          return;
        }

        // The sealed part of the request is its content, or a Byte
        // Sequence in a field when the request has no content.
        final field = wireRequest.headers[encapsulationHeader];
        final Uint8List encapsulated;
        if (field == null) {
          encapsulated = wireRequest.body;
        } else {
          encapsulated = (parseSfItem(field)!.value as SfBytes).value;
        }
        final (status, _, keys) = openRequest(
          encapsulatedRequest: encapsulated,
          decapsulationKeyFor: (id) =>
              id == sealingKeyId ? decapsulationKeyOf(sealingKey) : null,
          signerPublicKey: clientKey.publicKey,
        );
        expect(status, OpenRequestStatus.opened);

        final content = openResponse(keys!, wireResponse.body);
        expect(content, isNotNull);
        expect(content!.mediaType, response.headers['content-type']);
        expect(content.content, response.body);
      });

      test('one changed bit in the recorded request is rejected', () async {
        final PqRequest changed;
        if (wireRequest.body.isEmpty) {
          // No content: change the signed address instead.
          changed = PqRequest(
            wireRequest.method,
            wireRequest.uri.replace(path: '${wireRequest.uri.path}x'),
            headers: wireRequest.headers,
          );
        } else {
          final body = Uint8List.fromList(wireRequest.body);
          body[body.length ~/ 2] ^= 0x01;
          changed = PqRequest(
            wireRequest.method,
            wireRequest.uri,
            headers: wireRequest.headers,
            body: body,
          );
        }
        await expectLater(
          server(seal: sealed).open(changed),
          throwsA(isA<PqException>()),
        );
      });

      test('the request is rejected three minutes later', () async {
        final late = server(
          seal: sealed,
          clock: () => time.add(const Duration(minutes: 3)),
        );
        await expectLater(
          late.open(wireRequest),
          throwsA(
            isA<PqException>().having(
              (e) => e.reason,
              'reason',
              PqFailure.outsideTimeWindow,
            ),
          ),
        );
      });
    });
  }
}
