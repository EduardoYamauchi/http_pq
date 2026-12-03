// Hybrid Public Key Encryption (RFC 9180) in base mode, for one
// ciphersuite: ML-KEM-1024, HKDF-SHA384, AES-256-GCM.
//
// The three identifiers are registered in the IANA HPKE registries. The
// KEM follows draft-connolly-cfrg-hpke-mlkem-04, the reference of its
// registry entry: Encap() and Decap() are ML-KEM.Encaps and ML-KEM.Decaps
// of FIPS 203 and the shared secret goes into the key schedule unchanged.

import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';

import 'bytes.dart';
import 'hkdf.dart';

/// HPKE KEM identifier of ML-KEM-1024.
const int hpkeKemId = 0x0042;

/// HPKE KDF identifier of HKDF-SHA384.
const int hpkeKdfId = 0x0002;

/// HPKE AEAD identifier of AES-256-GCM.
const int hpkeAeadId = 0x0002;

/// Length of an encapsulated key (`Nenc`), an ML-KEM-1024 ciphertext.
const int hpkeEncLength = MlKem1024.ciphertextLength;

/// Length of an AEAD key (`Nk`).
const int hpkeKeyLength = Aes256Gcm.keyLength;

/// Length of an AEAD nonce (`Nn`).
const int hpkeNonceLength = Aes256Gcm.nonceLength;

/// Length of an AEAD tag (`Nt`).
const int hpkeTagLength = Aes256Gcm.tagLength;

/// `suite_id` of RFC 9180, section 5.1.
final Uint8List _suiteId = concatBytes([
  asciiBytes('HPKE'),
  i2osp(hpkeKemId, 2),
  i2osp(hpkeKdfId, 2),
  i2osp(hpkeAeadId, 2),
]);

final Uint8List _version = asciiBytes('HPKE-v1');

/// `LabeledExtract` of RFC 9180, section 4.
Uint8List _labeledExtract(List<int> salt, String label, List<int> ikm) =>
    hkdfExtract(
      salt,
      concatBytes([_version, _suiteId, asciiBytes(label), ikm]),
    );

/// `LabeledExpand` of RFC 9180, section 4.
Uint8List _labeledExpand(
  List<int> prk,
  String label,
  List<int> info,
  int length,
) => hkdfExpand(
  prk,
  concatBytes([i2osp(length, 2), _version, _suiteId, asciiBytes(label), info]),
  length,
);

/// The encryption context of RFC 9180, section 5.2, for either role.
///
/// [seal] is the sender's operation and [open] the recipient's. A context
/// is used for one of the two only.
final class HpkeContext {
  HpkeContext._(Uint8List key, this._baseNonce, this._exporterSecret)
    : _cipher = Aes256Gcm(key);

  /// `KeySchedule` of RFC 9180, section 5.1, in `mode_base`, which has no
  /// pre-shared key.
  factory HpkeContext.fromSharedSecret(Uint8List sharedSecret, List<int> info) {
    const modeBase = 0x00;
    final pskIdHash = _labeledExtract(const [], 'psk_id_hash', const []);
    final infoHash = _labeledExtract(const [], 'info_hash', info);
    final keyScheduleContext = concatBytes([
      [modeBase],
      pskIdHash,
      infoHash,
    ]);
    final secret = _labeledExtract(sharedSecret, 'secret', const []);
    return HpkeContext._(
      _labeledExpand(secret, 'key', keyScheduleContext, hpkeKeyLength),
      _labeledExpand(secret, 'base_nonce', keyScheduleContext, hpkeNonceLength),
      _labeledExpand(secret, 'exp', keyScheduleContext, hashLength),
    );
  }

  final Aes256Gcm _cipher;
  final Uint8List _baseNonce;
  final Uint8List _exporterSecret;
  int _sequence = 0;

  /// The nonce of the next message, for tests that compare it with a test
  /// vector (`ComputeNonce` of RFC 9180, section 5.2).
  Uint8List get nextNonce {
    final nonce = Uint8List.fromList(_baseNonce);
    final sequence = i2osp(_sequence, hpkeNonceLength);
    for (var i = 0; i < hpkeNonceLength; i++) {
      nonce[i] ^= sequence[i];
    }
    return nonce;
  }

  /// `IncrementSeq` of RFC 9180, section 5.2. The sequence number is kept
  /// in 32 bits, which the RFC allows, so the limit is 2^32 - 1 messages.
  void _increment() {
    if (_sequence >= 0xffffffff) {
      throw StateError('The HPKE context reached its message limit');
    }
    _sequence++;
  }

  /// `ContextS.Seal` of RFC 9180, section 5.2.
  Uint8List seal(Uint8List associatedData, Uint8List plaintext) {
    final ciphertext = _cipher.seal(
      nonce: nextNonce,
      plaintext: plaintext,
      associatedData: associatedData,
    );
    _increment();
    return ciphertext;
  }

  /// `ContextR.Open` of RFC 9180, section 5.2.
  ///
  /// Returns `null` if the ciphertext does not authenticate. The sequence
  /// number then stays where it was.
  Uint8List? open(Uint8List associatedData, Uint8List ciphertext) {
    final Uint8List plaintext;
    try {
      plaintext = _cipher.open(
        nonce: nextNonce,
        ciphertext: ciphertext,
        associatedData: associatedData,
      );
    } on AuthenticationException {
      return null;
    }
    _increment();
    return plaintext;
  }

  /// `Context.Export` of RFC 9180, section 5.3.
  Uint8List export(List<int> exporterContext, int length) =>
      _labeledExpand(_exporterSecret, 'sec', exporterContext, length);
}

/// `SetupBaseS` of RFC 9180, section 5.1.1.
///
/// Returns the encapsulated key and the sender's context.
///
/// Throws [InvalidKeyException] if [recipientPublicKey] is not a valid
/// ML-KEM-1024 encapsulation key.
(Uint8List enc, HpkeContext context) hpkeSetupBaseSender(
  Uint8List recipientPublicKey,
  List<int> info,
) {
  final encapsulation = MlKem1024.encapsulate(recipientPublicKey);
  return (
    encapsulation.ciphertext,
    HpkeContext.fromSharedSecret(encapsulation.sharedSecret, info),
  );
}

/// `SetupBaseR` of RFC 9180, section 5.1.1.
///
/// [decapsulationKey] is the expanded ML-KEM-1024 decapsulation key that
/// the 64-byte HPKE private key determines. [enc] must be [hpkeEncLength]
/// bytes long.
///
/// ML-KEM never reports a wrong ciphertext: it returns a secret nobody
/// else has (FIPS 203, implicit rejection). The failure then shows when the
/// first message does not open.
HpkeContext hpkeSetupBaseRecipient(
  Uint8List enc,
  Uint8List decapsulationKey,
  List<int> info,
) => HpkeContext.fromSharedSecret(
  MlKem1024.decapsulate(decapsulationKey, enc),
  info,
);

/// `Seal` of the AEAD (RFC 9180, section 4) with empty associated data.
Uint8List aeadSeal(Uint8List key, Uint8List nonce, Uint8List plaintext) =>
    Aes256Gcm(key).seal(nonce: nonce, plaintext: plaintext);

/// `Open` of the AEAD (RFC 9180, section 4) with empty associated data.
///
/// Returns `null` if the ciphertext does not authenticate.
Uint8List? aeadOpen(Uint8List key, Uint8List nonce, Uint8List ciphertext) {
  try {
    return Aes256Gcm(key).open(nonce: nonce, ciphertext: ciphertext);
  } on AuthenticationException {
    return null;
  }
}
