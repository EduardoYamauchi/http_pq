# Security self-assessment and risk register

This document is written and maintained by the project. It is **not** an
independent audit. Its purpose is to say plainly what was checked, what is
known to be weak and what is left to the application, so that a reviewer
can start from the real picture.

Last updated: 2026-12-11, for version 1.2.0.

Version 1.0.0 promises a stable API and a frozen wire format and nothing
else. It was released with every risk below in the state the table
shows.

## What the package is for

An application talks to its own server over HTTPS. The TLS key exchange of
Dart's `HttpClient` is not post-quantum today (see the README), so traffic
that is recorded now could be decrypted by a later quantum computer, and a
later forged certificate could not be told from a real one by TLS alone.

`http_pq` adds a second layer inside TLS, between two parties that already
hold each other's public keys:

- every request and response is signed with ML-DSA-87, and
- their content can be sealed with ML-KEM-1024, HKDF-SHA384 and
  AES-256-GCM.

The attacker it is designed against can read and change everything inside
the TLS connection, now or later: a TLS-terminating proxy, a party that
broke the key exchange, a holder of a mis-issued certificate. That attacker
should not be able to read sealed content, change any signed part of a
message without detection, replay a request, or pass off a response as the
answer to another request.

It is not designed against an attacker who has a private key of either
side, who controls the device or the server, or who only wants to prevent
communication.

## What was checked

| Area | Check | Result |
| --- | --- | --- |
| Signature base (RFC 9421) | The examples of sections 2.1.2, 2.2, 2.4, 2.5 and appendix B.2.1, B.2.3 to B.2.6 | All match |
| `ml-dsa-87` | The conformance vector of c2sp.org/httpsig-pq v1.0.1: public key from seed, signature base, deterministic signature, verification | All match |
| `Content-Digest` | The `sha-512` examples of RFC 9530 and RFC 9421 | All match |
| Structured Fields (RFC 9651) | The community suite: 1607 parsing records, 555 serialization records | All pass |
| HPKE, this ciphersuite | The ML-KEM-1024 vector of draft-ietf-hpke-pq-04, appendix A.3: shared secret, 10 ciphertexts with their nonces, 5 exported values | All match |
| HMAC-SHA-384 | RFC 4231 cases 1 to 7 and 174 Project Wycheproof cases | All pass |
| HKDF-SHA-384 | 83 Project Wycheproof cases | All pass |
| Sealed formats | Built and opened a second time from HPKE and HKDF alone, following doc/PROTOCOL.md | Agree |
| Tampering, in memory | Method, path, query, host, scheme, content, digest, signed fields, signature bytes, signature parameters, coverage, algorithm, tag, time window, nonce, wrong key, unknown key, sealed content, sealing key, a second client re-signing sealed content, and the same for responses | Rejected with the documented reason |
| Tampering, over a socket | The same main cases through `HttpClient` and `HttpServer` on the loopback interface, and through `fetch` in Chrome against a server on the Dart VM | Rejected |
| Fuzzing | About 44,000 damaged inputs per run, fixed seeds: the three Structured Fields parsers, Base64, the signature fields, the signature base, the digest field, sealed requests and responses, whole requests and whole responses | No reaction other than the documented ones. Nothing accepted that differed in a signed part |
| Timing | A statistical test in the style of dudect on five secret-dependent operations of this package, five runs, ahead-of-time build, Apple M2 Max | None flagged. See [R-09](#r-09-timing-and-memory) |
| Platforms | The Dart VM, JavaScript and WebAssembly in Chrome. The `dart:io` tests run on the VM only | All pass |
| Dependencies | A test fails if `pubspec.yaml` lists a runtime dependency other than `cnsa`, or if `lib/` imports another package | Passes |
| Algorithms | `dart run cnsa:audit lib example tool pubspec.yaml` | No algorithm outside CNSA 2.0 found |
| Line coverage | `lib/`, measured on the Dart VM | See the README. `lib/src/transport_web.dart` and `lib/src/transport_stub.dart` are not loaded on the VM and are not part of the figure |

What these checks do not show: that the composition of signature and
sealing is sound. That needs review by someone who does this for a living,
and it has not happened (R-01).

## Risk register

Severity is the project's own judgment of the harm if the risk
materializes in a typical use.

| Id | Risk | Severity | Status |
| --- | --- | --- | --- |
| R-01 | No independent review of the design or the code | High | Open |
| R-02 | Metadata is signed but not sealed | High | By design, documented |
| R-03 | No forward secrecy for sealed content | High | By design, documented |
| R-04 | Key distribution, rotation and revocation are left to the application | High | By design, documented. Old and new keys can be held side by side since 1.2.0 |
| R-05 | In a browser, the pinned keys arrive over the TLS this package does not trust | High | Documented |
| R-06 | Unregistered identifiers, and a frozen format with one implementation | Medium | Format frozen in 1.0.0. Identifiers unregistered |
| R-07 | Replay protection depends on the nonce store and on clocks | Medium | Documented |
| R-08 | Rejections are sent without a signature | Low | Documented |
| R-09 | No constant-time guarantee, key material stays in memory | Medium | Inherited from the runtime, measured on one machine |
| R-10 | Intermediaries that change messages break verification | Medium | Documented |
| R-11 | Large header fields | Low | Documented, not tested against proxies |
| R-12 | Cost of rejecting unauthenticated requests | Low | Partly mitigated |
| R-13 | Content length and timing are visible | Low | Documented |
| R-14 | Depends on drafts and on one upstream package | Medium | Open |
| R-15 | Not tested on phones, with HTTP/3, with the proxies people deploy or in other browsers | Medium | Open |
| R-16 | Single maintainer | Medium | Open |
| R-17 | Compromise of the release pipeline | High | Mitigated for releases after 0.1.0-dev.1 |

### R-01 No independent review

Neither the wire format nor the implementation has been reviewed by anyone
outside the project. The building blocks are standards, but the way they
are combined here is this project's own: which components a signature
covers, how a response is tied to its request, how the signer's key enters
the HPKE `info`. Mistakes in such compositions are common and are not found
by test vectors. Treat the package as experimental until a review exists.

### R-02 Metadata is signed but not sealed

Sealing covers the content and the `content-type` field. The method, the
address with its path and query, every other header field, the status code
and the key identifiers are signed, so they cannot be changed, but anyone
who can read inside the TLS connection can read them. Do not put secrets
into paths, query strings or header fields. An `authorization` field, a
cookie or an identifier in the URL stays as exposed as it is without this
package.

A response without content is not sealed at all. Its header fields are
signed and readable.

### R-03 No forward secrecy

The server's ML-KEM-1024 sealing key is long-lived. Whoever obtains its
seed can open every request ever sealed for it, and every response to such
a request, from recorded traffic (RFC 9180, section 9.7.4). The package has
no ratchet and no ephemeral server key.

A server can hold several sealing keys under different numbers, which lets
an application rotate: publish a new key, wait until clients use it, delete
the old seed. Deleting the seed is what limits the damage, and the package
cannot do that for the application.

### R-04 Key distribution is left to the application

The package verifies against the public keys it is given and has no opinion
on how they got there. There is no discovery, no certificate, no revocation
and no trust on first use. If an attacker can replace a pinned key, in the
app bundle, in a configuration service or on the server, every guarantee is
gone, and the package cannot notice.

A client key that leaks is revoked by removing it from the server's table,
which the application has to do. Seeds are not encrypted by this package.
Protect them with the platform key store or with file permissions.

Rotation. Since 1.2.0 each of the three kinds of key can be replaced with
the old and the new one accepted side by side: the server holds several
client keys by name and several sealing keys by number, as before, and a
client can now hold several server signing keys by the name the server
signs under (`serverPublicKeys`). A response must then name a key the
client holds and verify under it. The tests of `test/key_rotation_test.dart`
cover each case, and the rejection once an old key is removed. When to
rotate, how to hand out the new public keys and when to delete old seeds
stay with the application. Rotation does not give forward secrecy (R-03):
it bounds what one leaked sealing seed opens to the traffic of its period,
if the old seed is deleted.

### R-05 Browsers

A web page receives its code and, usually, its pinned keys over the same
TLS connection whose long-term confidentiality and authenticity are in
doubt. An attacker who can change that delivery can change the keys or the
code. In a browser the package therefore protects against a passive
attacker who records traffic, and against changes to API traffic by a party
that cannot change the page, but not against an attacker who can serve a
modified page. A signing key held by a page is also readable by any script
that runs in that page.

### R-06 Unregistered identifiers, a frozen format with one implementation

Two media types, one header field name, the signature tag and two HPKE
labels were made up for this package and are registered nowhere
(doc/PROTOCOL.md lists them). Another specification could come to use
one of the names for something else.

The wire format was frozen as format 1 in version 1.0.0.
doc/PROTOCOL.md records the decisions under "The freeze". The freeze has
a cost: a flaw in the format cannot be fixed inside format 1. The fix
would be a later format, and both sides would have to move to it. The
freeze was made with one implementation of the format, with the HPKE KEM
defined by an Internet-Draft (R-14) and with R-01 open.

What limits the damage: the `tag` parameter of the signature names the
format, so a later format can run next to this one, and three recorded
exchanges pin what format 1 accepts, so the freeze cannot be broken by
accident.

### R-07 Replay protection

- The default nonce store lives in the memory of one process. A second
  process does not see it, so a deployment with several processes needs a
  shared store behind the `NonceStore` interface, with an atomic insert.
- After a restart, the default store is empty. A request accepted before
  the restart can be accepted once more until its signature expires. With
  the default limits that is at most 6 minutes.
- The time window depends on the clocks of both sides. A client whose
  clock is off by more than the validity plus the skew is locked out. An
  attacker who can set the server's clock back can replay old requests
  once the store has forgotten them.
- A full store rejects new requests. Only requests with a valid signature
  and digest take up space, so this is a lever for an accepted client, not
  for a stranger.
- Responses carry no nonce. A response verifies only for the request whose
  `Signature-Input` it covers, and the client holds that request, so a
  response cannot be replayed to another request. The same response can be
  delivered twice to the same waiting request, which an HTTP client does
  not do.

### R-08 Unsigned rejections

When the server adapter rejects a request it answers 400, 401 or 413
without a signature, because it may not know the sender. A client cannot
tell such an answer from one that an attacker inserted. In both cases the
client reports a failure and no content, so the effect is a denial of
service, which an attacker in that position has anyway.

The status code tells the sender roughly which check failed. The checks
that depend on secret material (the signature and the opening of sealed
content) are only reached, in the case of opening, by a holder of an
accepted signing key.

### R-09 Timing and memory

Dart gives no constant-time guarantee and cannot reliably erase memory.
The primitives come from package `cnsa`, whose risk register describes what
was measured and what was not:
https://github.com/EduardoYamauchi/cnsa/blob/main/doc/SECURITY_REVIEW.md

The code added here handles secrets in HMAC, HKDF and the HPKE key
schedule, where the running time depends on lengths only as far as the
runtime allows.

`tool/timing_check.dart` measures that code with a statistical test in
the style of dudect (Reparaz, Balasch and Verbauwhede, 2016). Each case
times one operation on two classes of input that differ only in secret
data, and Welch's t-test compares the means. A case is flagged at |t| of
4.5 or more. Five runs on 2026-12-04, ahead-of-time build, Dart 3.12.0,
Apple M2 Max, with the machine in use:

| Case | Classes | Largest \|t\| of five runs | Verdict |
| --- | --- | --- | --- |
| HMAC-SHA-384 with a secret key | one fixed key against random keys | 2.09 | No difference found |
| HKDF-Extract with secret input and HKDF-Expand of the result | one fixed input against random inputs | 2.06 | No difference found |
| HPKE key schedule from a shared secret | one fixed shared secret against random ones | 2.77 | No difference found |
| Opening a sealed response | one fixed pair of response keys against random pairs | 2.30 | No difference found |
| Constant-time comparison | first byte differs against last byte differs | 2.85 | No difference found |
| Control: comparison with early exit | first byte differs against last byte differs | 41639.49 | Flagged, as it must be |

What this does not show:

- Passing does not prove constant time. It says that this number of
  samples on this machine could not tell the classes apart.
- It is one processor and one compiler, on a machine that was doing other
  work. CI runs the check on a shared Linux runner as an informational
  job. Nothing was measured under the JIT, in a browser or on a phone.
- ML-KEM, ML-DSA, AES-256-GCM and the hash functions are measured by the
  check of package `cnsa`, not here. Signing and sealing a whole request
  have no case.
- The HKDF case and the HPKE case gave a positive t in all five runs,
  from 1.07 to 2.77, which means the fixed secret took slightly longer.
  Five values of one sign suggest a small systematic difference, below
  what one run can flag. Its cause is not identified. It may come from
  the code, from the test or from the processor.
- A first version of three cases timed a single operation of a few
  microseconds, close to what the clock resolves, and was flagged in some
  runs. The cases now repeat the operation inside one measurement. The
  numbers above are from that version.

Three more runs on 2026-12-11, for 1.1.0, with the same code, the same
compiler and other programs open, flagged nothing. The largest |t| was
2.26 for HKDF, 2.04 for the comparison, 1.93 for opening a sealed
response, 1.82 for HMAC and 0.70 for the HPKE key schedule. The control
was flagged in every run, between 2,142 and 2,779. The HKDF case gave
0.94, 2.26 and -1.17 and the HPKE case 0.70, -0.57 and 0.31, so the sign
did not stay positive as it did on 2026-12-04.

Three runs for 1.2.0 the same morning, whose code differs only in how the
client picks the key of the server, flagged nothing either. The largest
|t| was 2.00 for opening a sealed response, 1.93 for the comparison, 1.90
for the HPKE key schedule, 1.04 for HKDF and 0.73 for HMAC. The control
was flagged in every run, between 2,652 and 6,450.

On 2026-12-04 the code that sees a seed, a shared secret or a key derived
from one was read for four things: a branch, a table index, a division or
a multiplication of a 0 or 1 bit that depends on the secret. The last one
follows risk R-15 of the cnsa register, where a Base64 decoder that
multiplied such bits took a time that depended on the key on some
processors.

| File | What it does with secrets | Found |
| --- | --- | --- |
| `lib/src/keys.dart` | Passes seeds to and from `cnsa` | Nothing |
| `lib/src/internal/hkdf.dart` | HMAC and HKDF with SHA-384 | Nothing. The branches depend on the length of the key and of the output |
| `lib/src/internal/hpke.dart` | Key schedule, nonces, export | Nothing. The loop that writes the sequence number depends on that number, which is public |
| `lib/src/internal/sealing.dart` | Response keys, sealed plaintext | Nothing in the key derivation. The plaintext is parsed with branches after it authenticated, and a malformed plaintext is reported like one that does not decrypt |
| `lib/src/internal/bytes.dart` | Random bytes, comparison | Nothing. The comparison does not stop at the first difference |
| `lib/src/internal/base64.dart` | Nothing | Encodes with a lookup table and decodes with branches. It only sees signatures, digests, sealed content and nonces, which travel in the clear |

No change to the code was needed. `test/secret_handling_test.dart` fails
if one of the first five files imports the Base64 code or contains a
division operator.

This was a reading of the source by the author of the code. It is not a
measurement and not a review by someone else (R-01).

### R-10 Intermediaries

Anything between the two ends that changes a signed part of a message
breaks verification: rewriting the path or the host, adding to or
re-encoding a signed header field, compressing or re-chunking content in a
way that changes its bytes, relabeling the signature. This is the purpose
of a signature, but it means the package cannot be used through gateways
that transform requests. The server adapter needs to be told the origin
that clients use, because the server sees only the path.

The address is compared after the normalization that Dart's `Uri` applies
(doc/PROTOCOL.md, deviation 4). Two different addresses that normalize to
the same text are the same address for this package. An application that
routes on the raw request line could see a difference that the signature
does not.

### R-11 Large header fields

A signature is 4627 bytes, which makes the `Signature` field about 6.2 kB.
A sealed request without content adds a field of about 2.1 kB. Servers and
proxies limit the size of header fields, and limits near 8 kB are common
defaults. The package was tested with `HttpServer` of `dart:io`, with
Chrome and through a proxy written for the tests, which has no such
limit. Whether a given proxy, load balancer or CDN passes these fields
was not tested.

Measured with `tool/benchmark.dart` on 2026-12-11: the three fields this
package adds to a request are 6511 bytes as HTTP/1.1 lines, 6190 of them
the `Signature` field. That leaves about 1.5 kB for every other header
field under a limit of 8 kB.

### R-12 Cost of rejecting requests

For a request from a stranger the server parses the signature fields and
stops at the unknown key identifier. For a request that names a known key
identifier it performs one ML-DSA-87 verification before it can reject, and
a SHA-512 over the content if the signature holds. The adapter limits the
content to 1 MiB by default and reads it into memory. There is no rate
limiting. Put the usual limits in front of the server.

Measured with `tool/benchmark.dart` on an Apple M2 Max on 2026-12-04,
ahead-of-time build: the server step that verifies a request with 1024
bytes of content took 2.17 ms, and 2.89 ms when the request was sealed.
That is the processor time a holder of a known key identifier can make
the server spend with each request.

### R-13 Length and timing

Sealing does not pad. The length of the content can be derived from the
length of the sealed message (RFC 9180, section 9.7.6), and the time and
size of each exchange are visible.

### R-14 Drafts and upstream

The HPKE KEM follows draft-connolly-cfrg-hpke-mlkem-04, the reference of
its IANA entry, and the `ml-dsa-87` signature algorithm follows a C2SP
specification. If the final documents differ, format 1 keeps what it
was frozen on and the new definition goes into a later format, which
clients and servers then have to move to. All primitives come from one package, `cnsa`, by
the same maintainer, which has not been independently audited either.

### R-15 What was not tested

- Flutter on phones or desktops. The code is pure Dart and the tests run
  on the VM and in Chrome, but no device was used.
- HTTP/3, HTTP/2 inside TLS and the HTTP/2 servers people deploy.
  `HttpClient` and `HttpServer` of `dart:io` speak HTTP/1.1, so the tests
  of the package never see HTTP/2. `tool/http2_check`, a package of its
  own, carries the same messages over HTTP/2 with `package:http2` on a
  plain socket: sealed requests with and without content, the 6.2 kB
  signature field, content of 256 kB, eight exchanges at once on one
  connection and a path changed after signing. `curl` reaches the same
  server as a second HTTP/2 client and gets the rejection of a request
  without a signature. Both ends of the protected exchange are
  `package:http2`, so this shows that the fields and the content survive
  HPACK and flow control in that one implementation. One observation from
  writing it: with `package:http2` 2.3.1, a response larger than the flow
  control window of 65,535 bytes never arrived when one call sent the
  content together with the end of the stream. Sending the content and
  then closing the stream worked. The cause was not looked for, and it is
  outside this package.
- Any proxy, load balancer or CDN that people deploy. `test/proxy_test.dart`
  runs the exchange through a reverse proxy and a forward proxy written
  for the tests with `dart:io`. They open a new connection, rewrite `Host`,
  change the case and the order of the field names, add fields and send
  the content in chunks, and the exchange passes. That shows the format
  survives what a well-behaved proxy changes. It says nothing about the
  limits and the rewriting of a particular product.
- HTTP clients other than `HttpClient` and `fetch`, and servers other than
  `HttpServer`. The `PqTransport` interface and `PqServer.open` are meant
  for them.
- Browsers other than Chrome. On 2026-12-04 Firefox did not start inside
  the sandbox the tests ran in on the development machine, and Safari was
  not tried. `dart test -p firefox` and `dart test -p safari` are the
  commands, and CI runs neither.
- The oldest SDK the pubspec allows, 3.10.0. CI is set up to test it.
- Content of more than a few hundred kilobytes. Messages are held in
  memory as a whole. There is no streaming.

### R-16 Single maintainer

One person maintains the package. Reviews and fixes depend on that
person's time.

### R-17 Compromise of the release pipeline

The package has one runtime dependency, `cnsa`, and a test fails if
another is added. The GitHub Actions of the workflows are pinned to commit
hashes, and Dependabot proposes their updates.

Releases are published by `.github/workflows/publish.yml` when a version
tag is pushed: CI gets a short-lived OIDC token that pub.dev accepts for
this repository only, and the job waits for a manual approval. There is no
long-lived publishing secret to steal.

The OpenSSF Scorecard checks run on the repository every week and on every
push to `main`, and
[the result is public](https://securityscorecards.dev/viewer/?uri=github.com/EduardoYamauchi/http_pq).

Version 0.1.0-dev.1 was uploaded from the maintainer's machine, before
that workflow existed.

## Reporting

See [SECURITY.md](../SECURITY.md).
