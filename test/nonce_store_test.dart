import 'package:http_pq/http_pq.dart';
import 'package:test/test.dart';

import 'support/fixtures.dart';

void main() {
  late TestClock clock;
  DateTime after(int seconds) => testTime.add(Duration(seconds: seconds));

  setUp(() => clock = TestClock());

  test('remembers a nonce once', () {
    final store = MemoryNonceStore(clock: clock.call);
    expect(store.remember('k', 'n1', after(60)), isTrue);
    expect(store.remember('k', 'n1', after(60)), isFalse);
    expect(store.remember('k', 'n1', after(600)), isFalse);
    expect(store.length, 1);
  });

  test('keeps the nonces of different keys apart', () {
    final store = MemoryNonceStore(clock: clock.call);
    expect(store.remember('a', 'n', after(60)), isTrue);
    expect(store.remember('b', 'n', after(60)), isTrue);
    expect(store.remember('a', 'm', after(60)), isTrue);
    // The pair is not a plain concatenation.
    expect(store.remember('ab', 'c', after(60)), isTrue);
    expect(store.remember('a', 'bc', after(60)), isTrue);
    expect(store.length, 5);
  });

  test('forgets a nonce when it expires', () {
    final store = MemoryNonceStore(clock: clock.call);
    expect(store.remember('k', 'n', after(60)), isTrue);
    clock.advance(const Duration(seconds: 59));
    expect(store.remember('k', 'n', after(60)), isFalse);
    clock.advance(const Duration(seconds: 1));
    expect(store.remember('k', 'n', after(120)), isTrue);
    expect(store.length, 1);
  });

  test('refuses new nonces when it is full, and recovers', () {
    final store = MemoryNonceStore(capacity: 3, clock: clock.call);
    expect(store.capacity, 3);
    expect(store.remember('k', 'a', after(10)), isTrue);
    expect(store.remember('k', 'b', after(20)), isTrue);
    expect(store.remember('k', 'c', after(30)), isTrue);
    expect(store.remember('k', 'd', after(30)), isFalse);
    expect(store.length, 3);
    // The known ones are still replays.
    expect(store.remember('k', 'a', after(30)), isFalse);

    clock.advance(const Duration(seconds: 10));
    expect(store.remember('k', 'd', after(30)), isTrue);
    expect(store.remember('k', 'e', after(30)), isFalse);
    clock.advance(const Duration(seconds: 30));
    expect(store.remember('k', 'e', after(100)), isTrue);
    expect(store.length, 1);
  });

  test('removes expired nonces from time to time', () {
    final store = MemoryNonceStore(clock: clock.call);
    for (var i = 0; i < 1500; i++) {
      expect(store.remember('k', 'early-$i', after(10)), isTrue);
    }
    expect(store.length, 1500);
    clock.advance(const Duration(seconds: 11));
    for (var i = 0; i < 1100; i++) {
      expect(store.remember('k', 'late-$i', after(100)), isTrue);
    }
    expect(store.length, lessThan(1500));
    expect(store.remember('k', 'late-0', after(100)), isFalse);
  });

  test('uses the system clock by default', () {
    final store = MemoryNonceStore();
    final soon = DateTime.now().add(const Duration(minutes: 1));
    expect(store.capacity, 100000);
    expect(store.remember('k', 'n', soon), isTrue);
    expect(store.remember('k', 'n', soon), isFalse);
    // A nonce that has already expired is not kept as a replay.
    final past = DateTime.now().subtract(const Duration(minutes: 1));
    expect(store.remember('k', 'old', past), isTrue);
    expect(store.remember('k', 'old', past), isTrue);
  });

  test('needs a positive capacity', () {
    expect(() => MemoryNonceStore(capacity: 0), throwsArgumentError);
    expect(() => MemoryNonceStore(capacity: -1), throwsArgumentError);
  });

  test(
    'a server uses the store it is given, also an asynchronous one',
    () async {
      final store = _AsyncStore();
      final server = newServer(nonceStore: store);
      final wire = newClient().protect(jsonRequest()).request;
      await server.open(wire);
      expect(store.seen.single, startsWith('client-1 '));
      expect(store.expiry.single, testTime.add(const Duration(seconds: 120)));
      expect(server.open(wire), rejectsWith(PqFailure.replayed));
    },
  );
}

final class _AsyncStore implements NonceStore {
  final List<String> seen = [];
  final List<DateTime> expiry = [];

  @override
  Future<bool> remember(String keyId, String nonce, DateTime expires) async {
    await Future<void>.delayed(Duration.zero);
    if (seen.contains('$keyId $nonce')) return false;
    seen.add('$keyId $nonce');
    expiry.add(expires);
    return true;
  }
}
