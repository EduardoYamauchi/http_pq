# http_pq

Post-quantum protection for HTTP requests in Dart and Flutter, at the
application layer, over ordinary HTTPS.

[![pub.dev](https://img.shields.io/pub/v/http_pq?logo=dart&label=pub.dev&include_prereleases)](https://pub.dev/packages/http_pq)
[![pub points](https://img.shields.io/pub/points/http_pq?logo=dart&label=pub%20points)](https://pub.dev/packages/http_pq/score)
[![CI](https://github.com/EduardoYamauchi/http_pq/actions/workflows/ci.yml/badge.svg)](https://github.com/EduardoYamauchi/http_pq/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/EduardoYamauchi/http_pq/badge)](https://securityscorecards.dev/viewer/?uri=github.com/EduardoYamauchi/http_pq)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Stable API, frozen wire format.** Since version 1.0.0 the public API
follows semantic versioning and the wire format, format 1, does not
change. The pre-releases 0.1.0-dev.1 and 0.1.0-dev.2 do not talk to it.
Read [Security](#security) before you rely on it.

**It does not change TLS.** The connection stays the platform's HTTPS,
with whatever key exchange the platform negotiates. This package signs and
seals the request and the response *inside* that connection, so that they
stay protected even if the TLS layer around them is read or broken later.

- **Signed requests and responses.** ML-DSA-87 signatures as HTTP Message
  Signatures (RFC 9421), over the method, the address, the header fields
  and a SHA-512 digest of the content (RFC 9530).
- **Sealed content.** Request and response content encrypted with HPKE
  (RFC 9180): ML-KEM-1024, HKDF-SHA384, AES-256-GCM.
- **Replay protection.** A time window and a nonce, with a store you can
  replace.
- **Pinned keys.** The application supplies every public key. No discovery
  and no trust on first use.
- **One dependency.** [`cnsa`](https://pub.dev/packages/cnsa) for the
  cryptographic primitives. Pure Dart: the VM, Flutter, JavaScript and
  WebAssembly.
- **Built on standards.** The exact wire format, with the section of the
  RFC behind each rule and every deviation, is in
  [doc/PROTOCOL.md](doc/PROTOCOL.md).

## Quick start

```sh
dart pub add http_pq
```

Each side generates its keys once, keeps the seeds secret and gives the
public keys to the other side over a channel it trusts:

```dart
final signingKey = PqSigningKey.generate(); // client and server, one each
final sealingKey = PqSealingKey.generate(); // server only
// Store signingKey.seed and sealingKey.seed. Hand out the publicKey of each.
```

The client:

```dart
import 'dart:convert';
import 'package:http_pq/http_pq.dart';

Future<void> main() async {
  final client = PqClient(
    signingKey: PqSigningKey.fromSeed(clientSeed),
    keyId: 'client-1',
    serverPublicKey: serverSigningPublicKey,
    serverSealingPublicKey: serverSealingPublicKey,
  );
  final response = await client.post(
    Uri.parse('https://api.example/orders'),
    utf8.encode('{"item":42}'),
    headers: {'content-type': 'application/json'},
  );
  // Verified, opened, and known to answer this request.
  print('${response.statusCode} ${utf8.decode(response.body)}');
  client.close();
}
```

The server, with `HttpServer` of `dart:io`:

```dart
import 'dart:io';
import 'package:http_pq/http_pq.dart';
import 'package:http_pq/io.dart';

Future<void> main() async {
  final server = PqServer(
    signingKey: PqSigningKey.fromSeed(serverSigningSeed),
    keyId: 'server-1',
    clientKeys: {'client-1': clientPublicKey},
    sealingKeys: {0: PqSealingKey.fromSeed(serverSealingSeed)},
  );
  final adapter = PqHttpAdapter(server, origin: 'https://api.example');
  final httpServer = await HttpServer.bind(InternetAddress.anyIPv4, 8080);
  await for (final request in httpServer) {
    await adapter.handle(request, (accepted) {
      // accepted.request is verified and opened. accepted.keyId says who.
      return PqResponse(200, body: accepted.request.body);
    });
  }
}
```

[example/](example/) has a client and a server that run as they are, and a
single program that prints the messages as they travel.

## Why at the application layer

A post-quantum key exchange in TLS would be the simpler answer, but a Dart
application cannot ask for one today. Measured on 2026-12-03 with Dart
3.12: `HttpClient` negotiated plain X25519 with a server that offers the
hybrid group X25519MLKEM768, and `dart:io` has no API to choose TLS groups.
[dart-lang/sdk#63670](https://github.com/dart-lang/sdk/issues/63670) tracks
it.

Until that changes, traffic recorded today can be decrypted once the key
exchange can be broken. `http_pq` protects the part that an application
controls: the messages it exchanges with its own server.

|  | Without http_pq | With http_pq |
| --- | --- | --- |
| Content of requests and responses | Protected by TLS only | Sealed with ML-KEM-1024, also inside TLS |
| Method, address, header fields, status code | Protected by TLS only | Signed. Still readable inside TLS |
| A changed or forged message | Detected by TLS only | Rejected by the ML-DSA-87 signature |
| A repeated request | Accepted | Rejected |
| Who sent the request | Whatever the application adds | The holder of a pinned client key |

## When Dart supports post-quantum TLS

[dart-lang/sdk#63670](https://github.com/dart-lang/sdk/issues/63670) asks
for the hybrid group X25519MLKEM768 in `dart:io`. On 2026-12-11 it was
still open. When it ships, the measurement of 2026-12-03 will be repeated,
and the section above will say from which Dart version the connection
itself is post-quantum.

`http_pq` keeps a job after that. TLS protects the connection, and this
package protects the messages:

- An ML-DSA-87 signature shows which client sent a request and which
  server answered it, and that neither was changed.
- A repeated request is rejected.
- The application pins the keys of both sides, apart from the
  certificates that TLS uses.
- Sealed content stays sealed after a proxy or a CDN ends the TLS
  connection, because only the holder of the sealing key can open it. This
  follows from the design. No test with a real proxy has been run.

## Related packages

| Package | Use it for |
| --- | --- |
| [`cnsa`](https://pub.dev/packages/cnsa) | The CNSA 2.0 suite only: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, SHA-512 |
| [`purepq`](https://pub.dev/packages/purepq) | ML-KEM and ML-DSA at every level, and JSON Web Tokens signed with ML-DSA |
| **`http_pq`** (this one) | Signed and sealed HTTP requests and responses over ordinary HTTPS |

None of them brings in third-party code: `cnsa` and `purepq` have no
dependencies, and `http_pq` depends only on `cnsa`. Every package in a
dependency tree is one more way in for a poisoned release, so a test in
each repository fails if a new dependency appears.

## Usage

### What is protected

With a sealing key, the content and the `content-type` field of every
request are encrypted, and so is the content of the response. Everything
else is signed and stays readable: the method, the whole address, every
header field you pass, the status code. Do not put secrets into the path,
the query or a header field.

Without `serverSealingPublicKey` the client only signs. A server with
`sealingKeys` rejects content that is not sealed, unless you pass
`requireSealing: false`.

Header fields that arrive without being signed are dropped.
`accepted.request.headers` on the server and `response.headers` on the
client contain only what the signature covers, so the application never
acts on a field an intermediary added.

### Another HTTP client

`PqClient.protect` and `PqExchange.open` do the cryptography without the
network, for use with `package:http`, `dio` or anything else:

```dart
final exchange = client.protect(
  PqRequest('GET', Uri.parse('https://api.example/orders/9')),
);
final wire = exchange.request; // method, uri, headers, body: send as is
final raw = await myHttpClient.send(wire);
final response = exchange.open(
  PqResponse(raw.statusCode, headers: raw.headers, body: raw.bodyBytes),
);
```

Send the request unchanged, do not follow redirects, and pass the response
as it arrived, with every header field and without decompression.
Alternatively implement `PqTransport` and give it to `PqClient`.

### Another server framework

`PqServer.open` takes a `PqRequest` and returns the accepted request, and
`PqAcceptedRequest.respond` returns the `PqResponse` to send. Build the
`PqRequest` from the method, the absolute address the client used, all
header fields and the content of the incoming request:

```dart
final accepted = await server.open(
  PqRequest(method, Uri.parse('https://api.example$pathAndQuery'),
      headers: headers, body: body),
);
final wire = accepted.respond(PqResponse(200, body: result));
```

Take the scheme and the host from configuration, not from the `Host` or a
forwarding header field.

### Browsers

On the web the client uses `fetch`. For a request to another origin the
server has to allow it with CORS: answer the preflight request, allow the
request header fields `signature`, `signature-input`, `content-digest`,
`http-pq-encapsulation` and your own, and expose the response header
fields `signature`, `signature-input`, `content-digest` and your own.
`test/hybrid/server.dart` shows a minimal version.

A browser does not let a page set some header fields, `cookie` and `date`
among them. The client refuses such a request with an `ArgumentError`,
because the browser would drop the field after it was signed. Read
[R-05](doc/SECURITY_REVIEW.md#r-05-browsers) on what pinned keys mean in a
web page.

### Replay protection

A request is valid for 60 seconds by default (`validity` on the client) and
is accepted once. The server rejects a signature that is valid for more
than 5 minutes (`maxValidity`) and allows 60 seconds of clock difference
(`clockSkew`).

The nonces of accepted requests go to a `NonceStore`. The default,
`MemoryNonceStore`, keeps them in the memory of one process. If your server
runs as several processes, implement the interface on something they
share:

```dart
final class SharedNonceStore implements NonceStore {
  @override
  Future<bool> remember(String keyId, String nonce, DateTime expires) =>
      database.insertIfAbsent('$keyId/$nonce', expiresAt: expires);
}
```

### Key rotation

Each of the three kinds of key can be replaced without a moment in which
requests fail. In each case one side accepts the old and the new key for a
while, the other side moves, and then the old key goes.

**The signing key of a client.** Add the new public key to `clientKeys`
of the server under a new name, move the client to the new key and name,
then remove the old entry.

```dart
clientKeys: {
  'client-1': oldClientPublicKey, // remove once the client has moved
  'client-1-2027': newClientPublicKey,
},
```

**The signing key of the server.** Since 1.2.0 a client accepts several
server keys, by the name the server signs under. Give the clients both
keys, switch the server to the new key and name, then drop the old key
from the clients.

```dart
final client = PqClient(
  signingKey: PqSigningKey.fromSeed(clientSeed),
  keyId: 'client-1',
  serverPublicKeys: {
    'server-1': oldServerPublicKey,
    'server-2': newServerPublicKey,
  },
  serverSealingPublicKey: serverSealingPublicKey,
);
```

A response must name one of these keys in its `keyid` and verify under
it. With `serverPublicKey`, a single key, the name is not checked, as in
earlier versions.

**The sealing key of the server.** `sealingKeys` holds keys by a number
from 0 to 255, and every sealed request says which one it used. Add the
new key under a new number, move the clients to it with
`serverSealingPublicKey` and `sealingKeyId`, then remove the old key.

```dart
sealingKeys: {
  0: PqSealingKey.fromSeed(oldSealingSeed), // remove once clients moved
  1: PqSealingKey.fromSeed(newSealingSeed),
},
```

Delete the old sealing seed once no client uses it. Whoever obtains a
sealing seed can open every recorded request sealed for it, and the
responses to those requests (see [What is not covered](#what-is-not-covered)).
Rotating often and deleting old seeds limits how much one leaked seed
opens.

The keys are fixed when a `PqClient` or `PqServer` is created. To change
them in a running process, create a new one.

### Errors

A message that is rejected throws `PqException`. Its `reason` is one of
`PqFailure`: `missingSignature`, `malformedMessage`, `insufficientCoverage`,
`unknownKey`, `invalidSignature`, `digestMismatch`, `outsideTimeWindow`,
`replayed`, `sealingRequired`, `openFailed`, `transport`.

Misuse of the API, such as a key of the wrong length or a header field the
package writes itself, throws `ArgumentError`.

When the server rejects a request, the client sees `missingSignature` with
the status code in the message, because the rejection carries no
signature. The reason is reported on the server, through `onRejected` of
the adapter.

### Sizes

| | Bytes |
| --- | --- |
| ML-DSA-87 public key | 2592 |
| ML-KEM-1024 public key | 1568 |
| Seed of a signing key, of a sealing key | 32, 64 |
| `Signature` header field | 6177 |
| Added to sealed request content | 1593 plus the length of the media type |
| Added to sealed response content | 50 plus the length of the media type |

A request without content carries its 1593 bytes in a header field of about
2.1 kB.

Measured on a request and a response that each carry 1024 bytes of JSON,
with a header field counted as its HTTP/1.1 line:

| Message | Bytes added | Of which |
| --- | --- | --- |
| Signed request | 6511 | `Signature` 6190, `Signature-Input` 205, `Content-Digest` 116 |
| Signed response | 6550 | `Signature` 6190, `Signature-Input` 244, `Content-Digest` 116 |
| Signed and sealed request | 8129 | The three fields 6511, sealing 1618 |
| Signed and sealed response | 6625 | The three fields 6550, sealing 75 |

![Bar chart of the bytes added to one message that carries 1,024 bytes of JSON. Signed request 6,511 and signed response 6,550. Signed and sealed request 8,129 and response 6,625. The Signature field is 6,190 bytes of each.](https://raw.githubusercontent.com/EduardoYamauchi/http_pq/main/doc/images/bytes-dark.png)

## Speed

Measured on an Apple M2 Max with macOS 27.2.1 and Dart 3.12.0, compiled
ahead of time, on 2026-12-11 for 1.1.0. A run of 1.2.0 the same day,
whose only change on this path is a lookup of the server key, gave the
same sizes and steps within the spread below. One exchange is a POST with 1024
bytes of JSON and a response of the same size, between a client and a
server in one process over HTTPS on the loopback interface. Lower is
better. Other programs were open during the measurement. The code is that
of 1.0.2, whose numbers, measured on a quieter machine on 2026-12-04, were
about 13% lower.

![Bar chart of the time of one exchange. Plain HTTPS 0.14 ms, signed 14.1 ms, signed and sealed 15.6 ms. The four steps measured in memory add up to 12.7 ms signed and 14.2 ms signed and sealed.](https://raw.githubusercontent.com/EduardoYamauchi/http_pq/main/doc/images/latency-dark.png)

| Exchange over HTTPS, loopback | Median | 5th to 95th percentile |
| --- | --- | --- |
| Without this package | 0.14 ms | 0.11 to 0.20 ms |
| Signed | 14.1 ms | 11.5 to 18.6 ms |
| Signed and sealed | 15.6 ms | 13.1 to 20.5 ms |

The protection costs about 14 to 16 ms of processor time for each
exchange on this machine. Each message is signed once and verified once
with ML-DSA-87, which the
[cnsa README](https://pub.dev/packages/cnsa#speed) measures at 3.5 ms to
sign and 2.2 ms to verify on the same machine. The steps, measured in
memory:

| Step | Signed | Signed and sealed |
| --- | --- | --- |
| Client protects the request | 3.95 ms | 4.68 ms |
| Server verifies and opens it | 2.45 ms | 3.28 ms |
| Server protects the response | 3.83 ms | 3.67 ms |
| Client verifies and opens it | 2.51 ms | 2.59 ms |
| Sum | 12.7 ms | 14.2 ms |

The values are medians. The two steps that sign spread from about 2.8 to
8.2 ms, because ML-DSA signing retries until a candidate signature is
safe to publish. A network round trip adds its own time to both sides of
the comparison.

Run it yourself. The header of
[`tool/benchmark.dart`](tool/benchmark.dart) shows how to create a
throwaway certificate for the HTTPS run:

```sh
dart compile exe tool/benchmark.dart -o /tmp/http_pq_benchmark
/tmp/http_pq_benchmark --certificate /tmp/cert.pem --key /tmp/key.pem
```

## What is tested

`dart test` runs 287 tests on the Dart VM, and 247 each compiled to
JavaScript and to WebAssembly in Chrome. The 62 tests that need `dart:io`
run on the VM only, and 22 tests of the `fetch` transport run in the
browser only.

- **RFC examples.** The signature bases of RFC 9421 (section 2.5,
  section 2.4, appendix B.2.1 and B.2.3 to B.2.6) and the `Content-Digest`
  examples of RFC 9530 and RFC 9421.
- **The `ml-dsa-87` conformance vector** of
  [c2sp.org/httpsig-pq](https://c2sp.org/httpsig-pq@v1.0.1): public key,
  signature base, deterministic signature, verification.
- **Structured Fields.** The community suite that RFC 9651 names: 1607
  parsing and 555 serialization records.
- **HPKE.** The ML-KEM-1024, HKDF-SHA384, AES-256-GCM vector of
  draft-ietf-hpke-pq-04.
- **HMAC and HKDF with SHA-384.** RFC 4231 and Project Wycheproof (174 and
  83 cases). No NIST vectors were used for these two.
- **Known answers for the wire format.** Three exchanges of format 1
  were recorded once: a sealed POST, a sealed GET and a signed POST that
  is not sealed. The tests open and verify the recorded bytes on every
  platform, so a change of what the format accepts fails a test.
- **Key rotation.** Each of the three kinds of key is replaced with the
  old and the new one accepted side by side. A response under a server
  key the client does not hold, or signed with another key than the one
  it names, is rejected, and so is a client that still uses a removed key.
- **Round trips** in memory, over a real socket between `HttpClient` and
  `HttpServer`, and from Chrome with `fetch` to a server on the Dart VM.
- **Intermediaries.** A reverse proxy in front of the server and a
  forward proxy on the client side, both written for the tests with
  `dart:io`. The proxy opens a new connection, rewrites `Host`, changes
  the case and the order of the field names, adds its own fields and
  sends the content in chunks. Sealed requests with and without content
  and content of 256 kB pass. A proxy that rewrites the path is rejected,
  as it must be.
- **HTTP/2.** `tool/http2_check` is a small package of its own that
  carries the same messages over HTTP/2 with `package:http2`, on a plain
  socket with prior knowledge. Six tests: a sealed POST with its 6.2 kB
  signature field, a sealed GET with its 2.1 kB field, content of 256 kB,
  eight exchanges at once on one connection, a path changed after
  signing, and `curl` as a second HTTP/2 client that gets the rejection
  of a request without a signature. HTTP/2 inside TLS, HTTP/3 and the HTTP/2 servers
  people deploy were not run.
- **Tampering.** A changed method, path, query, host, content, digest,
  header field, signature or signature parameter, an expired request, a
  request from the future, a replayed nonce, a wrong or unknown key,
  missing coverage, content that is not sealed, sealed content signed by
  another client, and the same for responses, including a response to
  another request.
- **Fuzzing.** About 44,000 damaged inputs per run with fixed seeds,
  against every function that reads data from the network.
- **API snapshot.** [`doc/public_api.txt`](doc/public_api.txt) lists the
  public API of the three libraries with full signatures. A test and a CI
  step fail when the source and the snapshot disagree, so the API cannot
  change by accident.
- **Coverage.** 99.9% of the lines of `lib/` that load on the Dart VM. CI
  fails below 99%. The `fetch` transport cannot be measured there and is
  exercised by the browser tests.

The numbers are from a run with Dart 3.12.

## What is not covered

- **TLS.** The handshake, certificates and the transport are the
  platform's.
- **Metadata.** The address, the header fields and the status code are
  signed, not encrypted. Lengths and timing are visible.
- **Forward secrecy.** Whoever obtains the server's sealing seed can open
  recorded content sealed for it. Rotate sealing keys and delete the old
  seeds, see [Key rotation](#key-rotation).
- **Key management.** Generating, storing, distributing and revoking keys
  is the application's job. The package accepts old and new keys side by
  side during a rotation, and the application decides when to move.
- **Interoperability.** Nobody else implements this wire format. Its media
  types, one header field and its labels are not registered.
- **Streaming.** Messages are held in memory as a whole.
- **Certification.** No certification and no FIPS validation.
- **Not tested:** Flutter on devices, HTTP/3, the proxies, load balancers
  and CDNs people deploy, browsers other than Chrome.

The full list, with reasons, is the
[risk register](doc/SECURITY_REVIEW.md).

## Security

The primitives come from [`cnsa`](https://pub.dev/packages/cnsa). Dart
gives no constant-time guarantee and cannot erase key material from memory.
[`tool/timing_check.dart`](tool/timing_check.dart) measures the code this
package adds around its secrets (HMAC, HKDF, the HPKE key schedule, the
keys of a sealed response) with a statistical test. Eleven runs on one
machine, five on 2026-12-04 and six on 2026-12-11, found no difference,
which is not a proof. CI runs it as an
informational job.

![Summary card. Checked: 2,162 Structured Fields suite records, about 44,000 damaged inputs per fuzzing run, 99.9% line coverage, one runtime dependency, the RFC 9421 and RFC 9530 examples, the ml-dsa-87 conformance vector, an HPKE vector, HMAC and HKDF vectors, round trips over a socket, over HTTP/2 and from Chrome, tampering and replay rejected, rotation of every kind of key tested, timing measured on five operations, public API pinned by a snapshot, wire format 1 frozen with recorded exchanges. Not yet: independent review of the composition, registered identifiers, a second implementation, HTTP/3, deployed proxies and other browsers, Flutter on devices, forward secrecy.](https://raw.githubusercontent.com/EduardoYamauchi/http_pq/main/doc/images/evidence-dark.png)

[doc/SECURITY_REVIEW.md](doc/SECURITY_REVIEW.md) lists what was checked and
17 known risks. To report a problem, see [SECURITY.md](SECURITY.md).

## References

- RFC 9421, HTTP Message Signatures
- [Post-Quantum Algorithms for HTTP Message Signatures](https://c2sp.org/httpsig-pq@v1.0.1), C2SP
- RFC 9530, Digest Fields
- RFC 9651, Structured Field Values for HTTP
- RFC 9180, Hybrid Public Key Encryption
- draft-connolly-cfrg-hpke-mlkem-04, ML-KEM for HPKE
- RFC 9458, Oblivious HTTP (the layout of sealed messages)
- RFC 5869, HKDF, and RFC 2104, HMAC
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA)

## API stability

The package follows semantic versioning. Since 1.0.0 a breaking change
needs a new major version, and the changelog says so when it happens.

[`doc/public_api.txt`](doc/public_api.txt) lists every public class,
method and constant of the three libraries with its signature. CI
compares it with the source on every commit, so the API cannot change
without an edit of that file showing up in review.

The wire format is frozen as format 1.
[doc/PROTOCOL.md](doc/PROTOCOL.md) describes it, and three recorded
exchanges in `test/vectors/format_1_exchange.dart` pin what it accepts.
A change of the bytes would be a later format with its own identifier.
A version that adds one keeps accepting format 1 until the next major
version.

These decisions hold from 1.0.0 on:

- A message is a `PqRequest` or a `PqResponse` that is held in memory as
  a whole.
- A key is made from a seed and gives its seed back. There are no key
  files.
- `PqTransport` and `NonceStore` are the two interfaces an application
  implements. A new method on either would be a breaking change.
- Every rejection is a `PqException` with a `PqFailure`. A new value of
  `PqFailure` would be a breaking change, because callers switch over
  it.
- The client returns only what the server signed, and the server hands
  the application only what the client signed.
- The package depends on `cnsa` and on nothing else at run time.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). A review of the design by someone
who knows the field is the most useful contribution.

## License

Apache-2.0. See [LICENSE](LICENSE).
