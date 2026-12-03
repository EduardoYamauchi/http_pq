// HPKE base mode with ML-KEM-1024, HKDF-SHA384 and AES-256-GCM, checked
// against the test vector of draft-ietf-hpke-pq-04, Appendix A.3.

import 'dart:convert';
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:http_pq/src/internal/hpke.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'vectors/hpke_ml_kem_1024_vector.dart';

void main() {
  final vector = jsonDecode(hpkeMlKem1024VectorJson) as Map<String, Object?>;
  Uint8List bytes(String name) => hexDecode(vector[name]! as String);

  group('draft-ietf-hpke-pq-04, Appendix A.3', () {
    test('names the suite of this package', () {
      expect(vector['mode'], 0);
      expect(vector['kem_id'], hpkeKemId);
      expect(vector['kdf_id'], hpkeKdfId);
      expect(vector['aead_id'], hpkeAeadId);
    });

    test('the private key determines the public key', () {
      final keyPair = MlKem1024.keyPairFromSeed(bytes('skRm'));
      expect(hexEncode(keyPair.encapsulationKey), vector['pkRm']);
    });

    test('Decap() gives the shared secret', () {
      final keyPair = MlKem1024.keyPairFromSeed(bytes('skRm'));
      expect(bytes('enc'), hasLength(hpkeEncLength));
      expect(
        hexEncode(
          MlKem1024.decapsulate(keyPair.decapsulationKey, bytes('enc')),
        ),
        vector['shared_secret'],
      );
    });

    test('the recipient opens every message in sequence', () {
      final keyPair = MlKem1024.keyPairFromSeed(bytes('skRm'));
      final context = hpkeSetupBaseRecipient(
        bytes('enc'),
        keyPair.decapsulationKey,
        bytes('info'),
      );
      final encryptions = (vector['encryptions']! as List<Object?>)
          .cast<Map<String, Object?>>();
      expect(encryptions, hasLength(10));
      expect(hexEncode(context.nextNonce), vector['base_nonce']);
      for (final (index, encryption) in encryptions.indexed) {
        expect(encryption['sequence_number'], index);
        expect(hexEncode(context.nextNonce), encryption['nonce']);
        final plaintext = context.open(
          hexDecode(encryption['aad']! as String),
          hexDecode(encryption['ct']! as String),
        );
        expect(plaintext, isNotNull, reason: 'sequence number $index');
        expect(hexEncode(plaintext!), encryption['pt']);
      }
    });

    test('the sender produces the same ciphertexts', () {
      final context = HpkeContext.fromSharedSecret(
        bytes('shared_secret'),
        bytes('info'),
      );
      for (final encryption
          in (vector['encryptions']! as List<Object?>)
              .cast<Map<String, Object?>>()) {
        final ciphertext = context.seal(
          hexDecode(encryption['aad']! as String),
          hexDecode(encryption['pt']! as String),
        );
        expect(hexEncode(ciphertext), encryption['ct']);
      }
    });

    test('exports the same secrets', () {
      final context = HpkeContext.fromSharedSecret(
        bytes('shared_secret'),
        bytes('info'),
      );
      final exports = (vector['exports']! as List<Object?>)
          .cast<Map<String, Object?>>();
      expect(exports, hasLength(5));
      for (final export in exports) {
        expect(
          hexEncode(
            context.export(
              hexDecode(export['exporter_context']! as String),
              export['L']! as int,
            ),
          ),
          export['exported_value'],
        );
      }
    });
  });

  group('context', () {
    final keyPair = MlKem1024.generateKeyPair();
    final info = Uint8List.fromList([1, 2, 3]);
    final empty = Uint8List(0);

    test('sender and recipient agree, message after message', () {
      final (enc, sender) = hpkeSetupBaseSender(keyPair.encapsulationKey, info);
      final recipient = hpkeSetupBaseRecipient(
        enc,
        keyPair.decapsulationKey,
        info,
      );
      for (var i = 0; i < 3; i++) {
        final message = Uint8List.fromList([i, i, i]);
        expect(recipient.open(empty, sender.seal(empty, message)), message);
      }
      expect(sender.export(const [9], 32), recipient.export(const [9], 32));
    });

    test('a different info, aad, ciphertext or order does not open', () {
      final (enc, sender) = hpkeSetupBaseSender(keyPair.encapsulationKey, info);
      final message = Uint8List.fromList([7, 7, 7]);
      final first = sender.seal(empty, message);
      final second = sender.seal(empty, message);

      final otherInfo = hpkeSetupBaseRecipient(
        enc,
        keyPair.decapsulationKey,
        Uint8List.fromList([1, 2, 4]),
      );
      expect(otherInfo.open(empty, first), isNull);

      final recipient = hpkeSetupBaseRecipient(
        enc,
        keyPair.decapsulationKey,
        info,
      );
      expect(recipient.open(Uint8List.fromList([0]), first), isNull);
      expect(recipient.open(empty, second), isNull);
      final damaged = Uint8List.fromList(first)..[0] ^= 1;
      expect(recipient.open(empty, damaged), isNull);
      expect(recipient.open(empty, Uint8List(3)), isNull);
      // A failed attempt does not advance the sequence number.
      expect(recipient.open(empty, first), message);
      expect(recipient.open(empty, second), message);
    });

    test('a damaged encapsulation gives a context that opens nothing', () {
      final (enc, sender) = hpkeSetupBaseSender(keyPair.encapsulationKey, info);
      final sealed = sender.seal(empty, Uint8List.fromList([1]));
      final damaged = Uint8List.fromList(enc)..[100] ^= 0x10;
      final recipient = hpkeSetupBaseRecipient(
        damaged,
        keyPair.decapsulationKey,
        info,
      );
      expect(recipient.open(empty, sealed), isNull);
    });

    test('an invalid recipient key is refused', () {
      expect(
        () => hpkeSetupBaseSender(
          Uint8List(1568)..fillRange(0, 1568, 0xff),
          info,
        ),
        throwsA(isA<InvalidKeyException>()),
      );
    });
  });
}
