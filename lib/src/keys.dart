import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';

/// An ML-DSA-87 key pair for signing requests or responses.
///
/// The private key is the 32-byte seed of FIPS 204, the only private key
/// form the `ml-dsa-87` HTTP signature algorithm defines. Give [publicKey]
/// to the other party and keep [seed] secret.
///
/// ```dart
/// final key = PqSigningKey.generate();
/// store(key.seed); // secret
/// publish(key.publicKey);
/// ```
final class PqSigningKey {
  PqSigningKey._(this._keyPair);

  /// Generates a new key pair from the platform's cryptographic random
  /// number generator.
  factory PqSigningKey.generate() => PqSigningKey._(MlDsa87.generateKeyPair());

  /// Rebuilds the key pair that a 32-byte [seed] determines.
  ///
  /// Throws [ArgumentError] if the seed is not exactly 32 bytes long.
  factory PqSigningKey.fromSeed(Uint8List seed) =>
      PqSigningKey._(MlDsa87.keyPairFromSeed(seed));

  /// Length of [seed] in bytes.
  static const int seedLength = MlDsa87.seedLength;

  /// Length of [publicKey] in bytes.
  static const int publicKeyLength = MlDsa87.publicKeyLength;

  final MlDsa87KeyPair _keyPair;

  /// The private key: 32 secret bytes that determine the whole key pair.
  ///
  /// It is not encrypted. Protect it with the platform key store or with
  /// file permissions.
  Uint8List get seed => _keyPair.seed!;

  /// The public key, 2592 bytes in the encoding of FIPS 204.
  Uint8List get publicKey => _keyPair.publicKey;
}

/// An ML-KEM-1024 key pair for opening sealed requests.
///
/// The private key is the 64-byte seed of FIPS 203, the private key form
/// of the HPKE KEM `ML-KEM-1024`. The server keeps [seed] secret and gives
/// [publicKey] to its clients.
final class PqSealingKey {
  PqSealingKey._(this._keyPair);

  /// Generates a new key pair from the platform's cryptographic random
  /// number generator.
  factory PqSealingKey.generate() =>
      PqSealingKey._(MlKem1024.generateKeyPair());

  /// Rebuilds the key pair that a 64-byte [seed] determines.
  ///
  /// Throws [ArgumentError] if the seed is not exactly 64 bytes long.
  factory PqSealingKey.fromSeed(Uint8List seed) =>
      PqSealingKey._(MlKem1024.keyPairFromSeed(seed));

  /// Length of [seed] in bytes.
  static const int seedLength = MlKem1024.seedLength;

  /// Length of [publicKey] in bytes.
  static const int publicKeyLength = MlKem1024.encapsulationKeyLength;

  final MlKem1024KeyPair _keyPair;

  /// The private key: 64 secret bytes that determine the whole key pair.
  ///
  /// It is not encrypted. Protect it with the platform key store or with
  /// file permissions.
  Uint8List get seed => _keyPair.seed!;

  /// The public key, 1568 bytes: the encapsulation key of FIPS 203.
  Uint8List get publicKey => _keyPair.encapsulationKey;
}

/// Signs [message] with ML-DSA-87 as the `ml-dsa-87` HTTP signature
/// algorithm defines `HTTP_SIGN`: pure ML-DSA, empty context, hedged.
///
/// Not exported from the package.
Uint8List signWithKey(PqSigningKey key, Uint8List message) =>
    MlDsa87.sign(key._keyPair.privateKey, message);

/// The expanded decapsulation key of [key], for `Decap()` of HPKE.
///
/// Not exported from the package.
Uint8List decapsulationKeyOf(PqSealingKey key) => key._keyPair.decapsulationKey;

/// Whether [publicKey] passes the input check that FIPS 203 requires of an
/// encapsulation key before it is used.
///
/// Not exported from the package.
bool isValidSealingPublicKey(Uint8List publicKey) {
  try {
    MlKem1024.encapsulate(publicKey);
    return true;
  } on InvalidKeyException {
    return false;
  }
}
