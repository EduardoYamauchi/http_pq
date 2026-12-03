import 'dart:async';

/// Remembers the nonces of accepted requests, so that a request is
/// accepted once only.
///
/// A server that runs as several processes needs a store they share, for
/// example a database with a unique index, behind this interface.
abstract interface class NonceStore {
  /// Records that [nonce] was used by the key [keyId].
  ///
  /// Returns `true` if the pair was not known and is now remembered at
  /// least until [expires]. Returns `false` if it was already known, in
  /// which case the request is a replay, or if it cannot be recorded.
  ///
  /// The check and the recording must be one atomic step.
  FutureOr<bool> remember(String keyId, String nonce, DateTime expires);
}

/// A [NonceStore] that keeps the nonces in the memory of this process.
///
/// A restart forgets them. A request that was accepted before the restart
/// can then be replayed until its signature expires, which is why the
/// server limits the validity of signatures.
final class MemoryNonceStore implements NonceStore {
  /// Creates a store that holds at most [capacity] nonces that have not
  /// expired.
  ///
  /// When the store is full, new nonces are refused and the requests that
  /// carry them are rejected, so the store fails closed.
  ///
  /// [clock] replaces the system clock in tests.
  MemoryNonceStore({this.capacity = 100000, DateTime Function()? clock})
    : _clock = clock ?? DateTime.now {
    if (capacity < 1) {
      throw ArgumentError.value(capacity, 'capacity', 'Must be positive');
    }
  }

  /// The largest number of nonces the store holds.
  final int capacity;

  final DateTime Function() _clock;

  /// Expiry in milliseconds since the epoch, by key identifier and nonce.
  final Map<String, int> _expiry = {};

  /// Number of insertions since expired entries were last removed.
  int _sinceSweep = 0;

  /// Number of nonces currently held, expired ones included until the
  /// next sweep.
  int get length => _expiry.length;

  void _sweep(int now) {
    _expiry.removeWhere((_, expires) => expires <= now);
    _sinceSweep = 0;
  }

  @override
  bool remember(String keyId, String nonce, DateTime expires) {
    final now = _clock().millisecondsSinceEpoch;
    // Neither string contains U+0000: both are Structured Field Strings.
    final entry = '$keyId\u0000$nonce';
    final known = _expiry[entry];
    if (known != null && known > now) return false;

    if (_expiry.length >= capacity || _sinceSweep >= 1024) _sweep(now);
    if (_expiry.length >= capacity) return false;
    _expiry[entry] = expires.millisecondsSinceEpoch;
    _sinceSweep++;
    return true;
  }
}
