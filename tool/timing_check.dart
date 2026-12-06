// A statistical timing check in the style of dudect (Reparaz, Balasch and
// Verbauwhede, "Dude, is my code constant time?", 2016).
//
// Each case times one operation on two classes of input that differ only in
// secret data. The classes are interleaved at random, the slowest five
// percent of all measurements are dropped to remove interruptions, and
// Welch's t-test compares the two means. A large |t| says the running time
// depends on the class.
//
// The cases cover the code this package adds around its secrets: HMAC and
// HKDF with SHA-384, the HPKE key schedule, the keys of a sealed response
// and the comparison of byte strings. ML-KEM, ML-DSA, AES-256-GCM and the
// hash functions come from package cnsa, which has a check of its own.
//
// Passing does not prove that the code is constant-time. It says that this
// machine, with this compiler and this number of samples, could not tell the
// classes apart. The control case uses a comparison that stops at the first
// difference, to show that the method detects a real leak.
//
// Compile it ahead of time for stable numbers:
//
//   dart compile exe tool/timing_check.dart -o timing_check
//   ./timing_check
//
// The exit code is 1 if a case is flagged or the control is not.

import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:http_pq/http_pq.dart';
import 'package:http_pq/src/internal/bytes.dart';
import 'package:http_pq/src/internal/hkdf.dart';
import 'package:http_pq/src/internal/hpke.dart';
import 'package:http_pq/src/internal/sealing.dart';

/// |t| at or above this value flags a case, the threshold dudect uses.
const double threshold = 4.5;

/// Keeps results alive so the compiler cannot drop the timed work.
int sink = 0;

final Random random = Random(20261204);

Uint8List randomBytes(int length) =>
    Uint8List.fromList(List<int>.generate(length, (_) => random.nextInt(256)));

/// One timing experiment.
final class TimingCase {
  TimingCase(
    this.name, {
    required this.classA,
    required this.classB,
    required this.samples,
    required this.prepare,
    required this.run,
    this.isControl = false,
  });

  final String name;
  final String classA;
  final String classB;
  final int samples;

  /// Loads the input for one measurement of class 0 or 1. Not timed. Both
  /// classes do the same work here and end up in the same buffers, so the
  /// state of the processor caches is the same when the timing starts.
  final void Function(int inputClass) prepare;

  /// The timed operation.
  final void Function() run;

  /// A control is expected to be flagged.
  final bool isControl;
}

final class TimingResult {
  TimingResult(this.meanA, this.meanB, this.t);

  final double meanA;
  final double meanB;
  final double t;
}

TimingResult measure(TimingCase timingCase) {
  final clock = Stopwatch()..start();
  final ticks = <List<int>>[<int>[], <int>[]];

  // Warm up both classes before measuring.
  for (var i = 0; i < timingCase.samples ~/ 10; i++) {
    timingCase.prepare(i & 1);
    timingCase.run();
  }
  for (var i = 0; i < timingCase.samples; i++) {
    final inputClass = random.nextInt(2);
    timingCase.prepare(inputClass);
    final start = clock.elapsedTicks;
    timingCase.run();
    ticks[inputClass].add(clock.elapsedTicks - start);
  }

  final pooled = [...ticks[0], ...ticks[1]]..sort();
  final cutoff = pooled[(pooled.length * 0.95).floor()];
  final a = ticks[0].where((value) => value <= cutoff).toList();
  final b = ticks[1].where((value) => value <= cutoff).toList();

  final meanA = _mean(a);
  final meanB = _mean(b);
  final standardError = sqrt(
    _variance(a, meanA) / a.length + _variance(b, meanB) / b.length,
  );
  final t = standardError == 0 ? 0.0 : (meanA - meanB) / standardError;
  return TimingResult(meanA, meanB, t);
}

double _mean(List<int> values) =>
    values.fold<int>(0, (sum, value) => sum + value) / values.length;

double _variance(List<int> values, double mean) =>
    values.fold<double>(
      0,
      (sum, value) => sum + (value - mean) * (value - mean),
    ) /
    (values.length - 1);

/// A comparison that returns at the first difference. This is the leak the
/// method must be able to see.
bool leakyEquals(Uint8List a, Uint8List b) {
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

List<TimingCase> buildCases() {
  final cases = <TimingCase>[];

  // 33 secrets of each kind: number 0 is the fixed one of class A, the
  // others are drawn at random for class B. One operation takes a few
  // microseconds, close to what the clock resolves, so a measurement
  // repeats it.
  final secrets = [for (var i = 0; i < 33; i++) randomBytes(48)];
  final message = randomBytes(64);
  final info = randomBytes(40);

  {
    final key = Uint8List(48);
    void prepare(int inputClass) =>
        key.setAll(0, secrets[inputClass == 0 ? 0 : 1 + random.nextInt(32)]);
    cases
      ..add(
        TimingCase(
          'HMAC-SHA-384 with a secret key',
          classA: 'one fixed key',
          classB: 'random keys',
          samples: 10000,
          prepare: prepare,
          run: () {
            for (var i = 0; i < 64; i++) {
              sink ^= hmacSha384(key, message)[0];
            }
          },
        ),
      )
      ..add(
        TimingCase(
          'HKDF-Extract with secret input and HKDF-Expand of the result',
          classA: 'one fixed input',
          classB: 'random inputs',
          samples: 10000,
          prepare: prepare,
          run: () {
            for (var i = 0; i < 24; i++) {
              final prk = hkdfExtract(message, key);
              sink ^= hkdfExpand(prk, info, 44)[0];
            }
          },
        ),
      );
  }

  {
    final sharedSecret = Uint8List(32);
    cases.add(
      TimingCase(
        'HPKE key schedule from a shared secret',
        classA: 'one fixed shared secret',
        classB: 'random shared secrets',
        samples: 10000,
        prepare: (inputClass) => sharedSecret.setRange(
          0,
          32,
          secrets[inputClass == 0 ? 0 : 1 + random.nextInt(32)],
        ),
        run: () {
          for (var i = 0; i < 8; i++) {
            final context = HpkeContext.fromSharedSecret(sharedSecret, info);
            sink ^= context.export(info, 32)[0];
          }
        },
      ),
    );
  }

  // The keys of a sealed response are derived from a secret that the HPKE
  // context of the request exports. Each of the 33 requests has its own.
  {
    final sealingKey = PqSealingKey.generate();
    final signerPublicKey = PqSigningKey.generate().publicKey;
    final content = SealedContent('application/json', randomBytes(256));
    final keys = <ResponseKeys>[];
    final responses = <Uint8List>[];
    for (var i = 0; i < 33; i++) {
      final (_, responseKeys) = sealRequest(
        keyId: 0,
        recipientPublicKey: sealingKey.publicKey,
        signerPublicKey: signerPublicKey,
        content: content,
      );
      keys.add(responseKeys);
      responses.add(sealResponse(responseKeys, content));
    }
    var index = 0;
    cases.add(
      TimingCase(
        'Opening a sealed response',
        classA: 'one fixed pair of response keys',
        classB: 'random pairs of response keys',
        samples: 10000,
        prepare: (inputClass) {
          final other = 1 + random.nextInt(32);
          index = inputClass == 0 ? 0 : other;
          // The keys of each request are objects of their own. Opening
          // once here brings the chosen ones into the processor caches,
          // so that the fixed pair is not faster just for being used more
          // often.
          sink ^= openResponse(keys[index], responses[index])!.content[1];
        },
        run: () {
          for (var i = 0; i < 4; i++) {
            sink ^= openResponse(keys[index], responses[index])!.content[0];
          }
        },
      ),
    );
  }

  {
    final reference = randomBytes(64);
    final firstDiffers = Uint8List.fromList(reference)..[0] ^= 1;
    final lastDiffers = Uint8List.fromList(reference)..[63] ^= 1;
    final candidate = Uint8List(64);
    void prepare(int inputClass) =>
        candidate.setAll(0, inputClass == 0 ? firstDiffers : lastDiffers);
    // One comparison takes less time than the clock can resolve, so a
    // measurement is 1024 of them.
    cases
      ..add(
        TimingCase(
          'Constant-time comparison',
          classA: 'first byte differs',
          classB: 'last byte differs',
          samples: 20000,
          prepare: prepare,
          run: () {
            for (var i = 0; i < 1024; i++) {
              if (constantTimeEquals(candidate, reference)) sink++;
            }
          },
        ),
      )
      ..add(
        TimingCase(
          'Control: comparison with early exit',
          classA: 'first byte differs',
          classB: 'last byte differs',
          samples: 20000,
          isControl: true,
          prepare: prepare,
          run: () {
            for (var i = 0; i < 1024; i++) {
              if (leakyEquals(candidate, reference)) sink++;
            }
          },
        ),
      );
  }

  return cases;
}

void main() {
  stdout
    ..writeln('Statistical timing check, threshold |t| < $threshold')
    ..writeln('${Platform.operatingSystem} ${Platform.version}')
    ..writeln();

  var failed = false;
  final rows = <String>[];
  for (final timingCase in buildCases()) {
    final result = measure(timingCase);
    final flagged = result.t.abs() >= threshold;
    if (flagged != timingCase.isControl) failed = true;
    final difference =
        100 *
        (result.meanA - result.meanB) /
        ((result.meanA + result.meanB) / 2);
    final String verdict;
    if (timingCase.isControl) {
      verdict = flagged ? 'flagged, as expected' : 'NOT FLAGGED';
    } else {
      verdict = flagged ? 'FLAGGED' : 'ok';
    }
    stdout
      ..writeln(timingCase.name)
      ..writeln('  ${timingCase.classA} against ${timingCase.classB}')
      ..writeln(
        '  t = ${result.t.toStringAsFixed(2).padLeft(7)}   '
        'difference = ${difference.toStringAsFixed(3)}%   $verdict',
      );
    rows.add(
      summaryRow(
        timingCase,
        result,
        verdict,
        counts: flagged != timingCase.isControl,
      ),
    );
  }

  stdout
    ..writeln()
    ..writeln('sink: $sink');
  writeSummary(
    'Timing check',
    failed
        ? 'A case that counts was flagged. It is in bold. A shared runner is '
              'noisy: measure it again before trusting or dismissing it, and '
              'read it before any release.'
        : 'No case that counts was flagged.',
    rows,
  );
  exitCode = failed ? 1 : 0;
}

/// One row of the table [writeSummary] writes. [counts] puts it in bold.
String summaryRow(
  TimingCase timingCase,
  TimingResult result,
  String verdict, {
  required bool counts,
}) {
  final difference =
      100 * (result.meanA - result.meanB) / ((result.meanA + result.meanB) / 2);
  final cells = [
    timingCase.name,
    '${timingCase.classA} against ${timingCase.classB}',
    result.t.toStringAsFixed(2),
    '${difference.toStringAsFixed(3)}%',
    verdict,
  ].map((cell) => counts ? '**$cell**' : cell);
  return '| ${cells.join(' | ')} |';
}

/// Appends [rows] to the file that GITHUB_STEP_SUMMARY names, under a
/// heading with [title], the processor model and [note]. Does nothing
/// outside GitHub Actions, so a flagged case shows on the page of the run
/// and not only in the log.
void writeSummary(String title, String note, List<String> rows) {
  final path = Platform.environment['GITHUB_STEP_SUMMARY'];
  if (path == null || path.isEmpty) return;
  File(path).writeAsStringSync(
    [
      '### $title',
      '',
      'Processor: ${processorModel()}. Threshold |t| < $threshold.',
      '',
      note,
      '',
      '| Case | Classes | t | Difference | Verdict |',
      '| --- | --- | --- | --- | --- |',
      ...rows,
      '',
      '',
    ].join('\n'),
    mode: FileMode.append,
  );
}

/// The model name of the processor on Linux, or a placeholder elsewhere.
String processorModel() {
  try {
    for (final line in File('/proc/cpuinfo').readAsLinesSync()) {
      if (line.startsWith('model name')) {
        return line.substring(line.indexOf(':') + 1).trim();
      }
    }
  } on FileSystemException {
    // Not Linux.
  }
  return 'not known';
}
