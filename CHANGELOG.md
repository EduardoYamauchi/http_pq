# Changelog

## 1.2.0

The wire format is that of 1.0.0.

New:

- Rotation of the signing key of the server. `PqClient` takes
  `serverPublicKeys`, the server keys it accepts by the name the server
  signs under, as an alternative to `serverPublicKey`. A response must
  name one of them in its `keyid` and verify under it. `serverPublicKey`
  is now optional, and exactly one of the two must be given. With
  `serverPublicKey` the name is not checked, as before.
- The README has a section on rotating each of the three kinds of key.

Tests:

- `test/key_rotation_test.dart` replaces each kind of key with the old and
  the new one accepted side by side, and checks the rejection once the old
  one is gone.
- Three more runs of the timing check, none flagged. One benchmark run
  matched the 1.1.0 numbers of the same day, so the speed tables stay.

## 1.1.0

The code and the wire format are those of 1.0.0.

Compatibility:

- The minimum Dart SDK is now 3.10.0, and CI tests 3.10.0 next to the
  current stable SDK. Projects on Dart 3.9 keep resolving to 1.0.2.

Documentation:

- The README has a section on what changes when Dart supports
  post-quantum TLS (dart-lang/sdk#63670) and what this package still adds
  then.
- Speed, three more timing runs and the charts are measured again for
  1.1.0. The bytes added to a message were measured before format 1 was
  frozen, whose shorter tag saves 2 bytes, and are corrected: 6511 for a
  signed request instead of 6513.

## 1.0.2

Tooling only. The code and the wire format are those of 1.0.0.

- The timing check writes a table of its results and the processor model
  to the summary of the CI run, with flagged cases in bold, so they show on
  the page of the run and not only in the log.

## 1.0.1

Documentation only. The code and the wire format are those of 1.0.0.

- Why at the application layer comes after Quick start, followed by a
  short section on the related packages, `cnsa`, `purepq` and
  `http_pq`, and why none of them takes third-party code.

## 1.0.0

First stable release. The public API is that of 0.1.0-dev.2 and now
follows semantic versioning. The risk register in
`doc/SECURITY_REVIEW.md` keeps every risk in the status it had, except
R-06, which now describes the frozen format.

Breaking, compared with the pre-releases:

- The wire format is frozen as format 1. The `tag` parameter of the
  signature is now `http_pq/1`, and the two HPKE strings are
  `http_pq/1 request` and `http_pq/1 response`. Nothing else on the wire
  changed, but a client or a server of 0.1.0-dev.1 or 0.1.0-dev.2 does
  not talk to this version. `doc/PROTOCOL.md` records the decisions of
  the freeze and how a later format would arrive.

Added:

- The README has an API stability section that says what holds from
  1.0.0 on.
- Known answers for format 1: three recorded exchanges in
  `test/vectors/format_1_exchange.dart`, written by
  `tool/record_exchange.dart`, and 16 tests that open and verify them on
  the Dart VM, in JavaScript and in WebAssembly.

## 0.1.0-dev.2

Second pre-release. The wire format `http_pq/0.1` and the public API of
0.1.0-dev.1 are unchanged: the code under `lib/` differs in comments
only. The package now requires cnsa 1.1.0.

- `doc/PROTOCOL.md` lists what has to happen before the wire format is
  frozen for 1.0: eleven entries, four of which depend on people outside
  the project. The risk register says why Firefox and Safari were not
  run.
- `tool/http2_check`, a package of its own that is not published, runs
  the exchange over HTTP/2 with `package:http2`, and CI runs it on both
  SDKs. HTTP/2 inside TLS and HTTP/3 were not run.
- Tests that run the exchange through a reverse proxy and a forward proxy
  written with `dart:io`, in `test/proxy_test.dart`. Products that people
  deploy were not run.
- `tool/benchmark.dart` measures the bytes the protection adds to a
  message and the time of an exchange next to plain HTTPS. The README has
  the numbers of an Apple M2 Max in a new Speed section and under Sizes,
  and the risk register quotes them under R-11 and R-12.
- The README shows three charts: bytes added to a message, time of an
  exchange and a summary of what is checked and what is not.
  `tool/build_charts.py` draws them, and the published package leaves the
  images out.
- `tool/timing_check.dart`, a statistical timing check of the code that
  handles secrets: HMAC, HKDF, the HPKE key schedule, the keys of a sealed
  response and the comparison of byte strings. Five runs on one machine
  found no difference. CI runs it as an informational job that logs the
  processor and reports a flagged case as a warning.
- The OpenSSF Scorecard checks run on the repository every week and on
  every push to `main`, and the README shows the result. The risk register
  gained R-17, the release pipeline, which the publishing workflow and the
  pinned actions mitigate.
- `doc/public_api.txt` lists the public API of `http_pq.dart`, `io.dart`
  and `web.dart` with full signatures. `tool/api_snapshot.dart` writes it,
  and a test and a CI step fail when the source and the snapshot disagree.
  The API of a pre-release may still change. The snapshot makes each
  change a visible edit.
- The code that handles seeds, shared secrets and derived keys was read
  for a branch, a table index, a division or a multiplication of a 0 or 1
  bit that depends on a secret. Nothing was found and no code changed.
  The risk register lists the files, and a new test fails if one of them
  imports the Base64 code or divides.
- Requires cnsa 1.1.0 or later. Every test passes with it on the Dart VM,
  in JavaScript and in WebAssembly.

## 0.1.0-dev.1

First pre-release. The wire format, identified by `http_pq/0.1`, may change
before 1.0, and a client and a server must run the same version.

Added:

- `PqClient`: signs requests with ML-DSA-87 as HTTP Message Signatures
  (RFC 9421), seals their content with HPKE (ML-KEM-1024, HKDF-SHA384,
  AES-256-GCM), and verifies and opens the responses. Sends with
  `HttpClient` of `dart:io` or with `fetch` on the web.
- `PqServer`: verifies and opens requests and protects the responses,
  independent of any HTTP framework. `PqHttpAdapter` in
  `package:http_pq/io.dart` connects it to `HttpServer`.
- `PqSigningKey` and `PqSealingKey`, generated or rebuilt from a seed.
- Replay protection with a time window and a `NonceStore`, with
  `MemoryNonceStore` as the default.
- `PqException` with a `PqFailure` reason for every rejected message.
- `PqTransport`, the interface for other HTTP clients, with `PqIoTransport`
  and `PqFetchTransport`.
- `doc/PROTOCOL.md`, the wire format with its references and deviations,
  and `doc/SECURITY_REVIEW.md`, the risk register.
