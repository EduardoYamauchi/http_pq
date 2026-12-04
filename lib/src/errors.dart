/// Why a message was rejected.
enum PqFailure {
  /// The message carries no signature of this package: the `Signature` or
  /// `Signature-Input` field is absent, or no signature has the tag of the
  /// wire format.
  missingSignature,

  /// A field, a signature parameter or the sealed content does not have
  /// the form the wire format requires, or a signed component is missing
  /// from the message.
  malformedMessage,

  /// The signature does not cover a component that must be covered.
  insufficientCoverage,

  /// The signature names a key that is not configured, or the sealed
  /// content names a sealing key that is not configured.
  unknownKey,

  /// The ML-DSA-87 signature does not verify, or it names another
  /// algorithm. A changed method, address, header or digest ends here.
  invalidSignature,

  /// The content does not match the `Content-Digest` field.
  digestMismatch,

  /// The signature is not valid at the current time: created in the
  /// future, expired, or valid for longer than the verifier allows.
  outsideTimeWindow,

  /// The nonce of the signature was seen before.
  replayed,

  /// The content is not sealed where it must be, or sealed where it must
  /// not be.
  sealingRequired,

  /// The sealed content does not decrypt.
  openFailed,

  /// The HTTP exchange itself failed: no connection, or content that is
  /// longer than the configured limit.
  transport,
}

/// Thrown when a request or a response is rejected.
///
/// Every failure that comes from received data ends in this one type:
/// a missing or wrong signature, a changed message, an expired or replayed
/// request, content that does not open. [reason] says which.
///
/// Misuse of the API by the caller, such as a key of the wrong length or a
/// header that cannot be signed, is reported with [ArgumentError] instead.
final class PqException implements Exception {
  /// Creates an exception for [reason] with a human readable [message].
  const PqException(this.reason, this.message, {this.cause});

  /// The kind of failure.
  final PqFailure reason;

  /// Human readable description of what was rejected.
  ///
  /// The text never contains key material or content.
  final String message;

  /// The error of the platform behind a [PqFailure.transport] failure.
  final Object? cause;

  @override
  String toString() => 'PqException(${reason.name}): $message';
}
