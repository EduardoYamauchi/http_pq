# Wire format 1 of http_pq

This document describes exactly what `http_pq` puts on the wire and what it
accepts, with the section of the standard behind each rule. It is the
reference for anyone who wants to check the package or talk to it from
another language.

Status: frozen. The format is identified by the string `http_pq/1`, and
version 1.0.0 of the package is the first to speak it. Its bytes do not
change any more: a change would be a new format with a new identifier,
as [The freeze](#the-freeze) describes. The pre-releases 0.1.0-dev.1 and
0.1.0-dev.2 spoke the same layout under the identifier `http_pq/0.1` and
do not talk to version 1.

Nobody else implements the format yet, so no interoperability is claimed
for it as a whole. The parts that are plain standards (the signature and
the digest) can be verified by any implementation of those standards that
knows the `ml-dsa-87` algorithm.

Everything here was written from the primary texts, read on 2026-12-03.
Where a text left a question open, the document says so in
[Open points](#open-points).

## Building blocks

| Purpose | Standard | Used |
| --- | --- | --- |
| Signature over the message | RFC 9421, HTTP Message Signatures | Sections 2, 2.1, 2.1.2, 2.2, 2.3, 2.4, 2.5, 3.1, 3.2, 4.1, 4.2 |
| Signature algorithm | "Post-Quantum Algorithms for HTTP Message Signatures", https://c2sp.org/httpsig-pq@v1.0.1 | `ml-dsa-87` |
| Digest of the content | RFC 9530, Digest Fields | Section 2, `Content-Digest` with `sha-512` |
| Syntax of the three fields | RFC 9651, Structured Field Values for HTTP | Dictionary, Inner List, Item, String, Integer, Byte Sequence |
| Sealing | RFC 9180, HPKE | Base mode, sections 5.1.1, 5.2, 5.3 |
| HPKE KEM | draft-connolly-cfrg-hpke-mlkem-04 | ML-KEM-1024 |
| Layout of sealed messages | RFC 9458, Oblivious HTTP | Sections 4.1 to 4.4, reused as section 4.6 describes |
| Key derivation | RFC 5869 (HKDF) and RFC 2104 (HMAC) with SHA-384 | Inside HPKE and for the response |

The cryptographic primitives (ML-DSA-87, ML-KEM-1024, AES-256-GCM, SHA-384,
SHA-512) come from package `cnsa`. HMAC, HKDF, HPKE and the Structured
Fields parser are implemented in this package.

## Identifiers

### Registered

These were found in the IANA registries on 2026-12-03. The text in the
right column is what the registry says.

| Identifier | Registry | Entry |
| --- | --- | --- |
| `ml-dsa-87` | HTTP Signature Algorithms (last updated 2026-10-23) | "ML-DSA-87 using FIPS 204", status Active, reference https://c2sp.org/httpsig-pq@v1.0.1 |
| `sha-512` | Hash Algorithms for HTTP Digest Fields (last updated 2024-05-22) | "The SHA-512 algorithm.", status Active, references RFC 6234, RFC 4648, RFC 9530 |
| KEM `0x0042` | HPKE KEM Identifiers (last updated 2026-11-10) | ML-KEM-1024, Nsecret 32, Nenc 1568, Npk 1568, Nsk 64, reference draft-connolly-cfrg-hpke-mlkem-04 |
| KDF `0x0002` | HPKE KDF Identifiers | HKDF-SHA384, Nh 48, reference RFC 5869 |
| AEAD `0x0002` | HPKE AEAD Identifiers | AES-256-GCM, Nk 32, Nn 12, Nt 16 |
| `Signature`, `Signature-Input` | HTTP Field Name Registry (last updated 2026-11-02) | permanent, RFC 9421, sections 4.2 and 4.1 |
| `Content-Digest` | HTTP Field Name Registry | permanent, RFC 9530, section 2 |

The reference of the ML-KEM-1024 entry is an Internet-Draft, not an RFC. A
later revision could change the definition. See [Open points](#open-points).

### Provisional

These are not registered anywhere. They were chosen for this package and
carry its name so that they cannot be mistaken for a standard. Format 1
keeps them as they are. A registered name would belong to a later format.

| Identifier | Kind | Meaning |
| --- | --- | --- |
| `application/x.http-pq-req` | Media type in the unregistered `x.` tree of RFC 6838, section 3.4 | A sealed request |
| `application/x.http-pq-res` | Media type, same tree | A sealed response |
| `Http-Pq-Encapsulation` | HTTP field name | Carries a sealed request that has no content |
| `http_pq/1` | Value of the `tag` signature parameter (RFC 9421, section 2.3) | Names this format and its version |
| `http_pq/1 request` | Constant string of the HPKE `info` | As RFC 9458, section 4.6 asks of a new format |
| `http_pq/1 response` | HPKE exporter context | Same |
| `pq` | Label of the signature in `Signature-Input` and `Signature` | Verifiers do not depend on it, except as noted in deviation 9 |

RFC 6838 discourages the `x.` tree. Format 1 uses it all the same,
because a name in the vendor tree has to be registered and no
registration was made.

## Keys

| Key | Algorithm | Private form | Public form |
| --- | --- | --- | --- |
| Signing key of a client or a server | ML-DSA-87 (FIPS 204) | 32-byte seed | 2592 bytes |
| Sealing key of a server | ML-KEM-1024 (FIPS 203) | 64-byte seed | 1568 bytes, the encapsulation key |

These are the key forms the two specifications define: `Ks` and `Kv` of
`ml-dsa-87`, and `Nsk` and `Npk` of the HPKE KEM.

Every public key is configured by the application. A client holds the
signing public key of its server and, for sealing, its sealing public key. A
server holds a table from key identifier to client public key. Nothing is
fetched, discovered or trusted on first use.

The `keyid` parameter of a signature is the name under which the verifier
looks up the key. It is a non-empty string of printable ASCII. The key
identifier of a sealing key is a number from 0 to 255.

## A protected request

### Fields

Field names are lowercase. A field that occurs more than once is treated as
one value, joined with a comma and a space, and a value has no leading or
trailing spaces or tabs (RFC 9421, section 2.1). A value that the client
signs consists of printable ASCII, spaces and tabs.

The application cannot set these fields, because the package or the HTTP
stack writes them: `signature`, `signature-input`, `content-digest`,
`content-length`, `http-pq-encapsulation`, `host`, `connection`,
`transfer-encoding`.

### Sealing the content

When the client is configured with a sealing key, it seals the content and
the `content-type` field of every request.

The plaintext is called Sealed Content:

```
Sealed Content {
  Media Type Length (16),
  Media Type (8 * Media Type Length),
  Content (..),
}
```

Media Type is the value of the `content-type` field of the application in
ASCII, or empty if there was none. Content is the content of the request and
can be empty.

The Encapsulated Request has the layout of RFC 9458, section 4.1:

```
Encapsulated Request {
  Key Identifier (8),
  HPKE KEM ID (16) = 0x0042,
  HPKE KDF ID (16) = 0x0002,
  HPKE AEAD ID (16) = 0x0002,
  Encapsulated KEM Shared Secret (8 * 1568),
  HPKE-Protected Sealed Content (..),
}
```

It is built as in RFC 9458, section 4.3, with two differences that are
listed under [Deviations](#deviations) (numbers 12 and 13):

```
hdr  = concat(encode(1, key_id), encode(2, 0x0042),
              encode(2, 0x0002), encode(2, 0x0002))
info = concat(encode_str("http_pq/1 request"), encode(1, 0), hdr,
              signer_public_key)
enc, sctxt = SetupBaseS(pkR, info)
ct   = sctxt.Seal("", sealed_content)
enc_request = concat(hdr, enc, ct)
```

`signer_public_key` is the 2592-byte ML-DSA-87 public key of the client that
signs the request. `pkR` is the sealing public key of the server. `enc` is
an ML-KEM-1024 ciphertext, and the ML-KEM shared secret enters the HPKE key
schedule unchanged, as draft-connolly-cfrg-hpke-mlkem-04 defines.

The Encapsulated Request travels in one of two places:

- If the request has content: it replaces the content, and the
  `content-type` field becomes `application/x.http-pq-req`.
- If the request has no content: the request stays without content and
  without a `content-type` field, and the Encapsulated Request travels in
  the field `http-pq-encapsulation` as a Byte Sequence (RFC 9651,
  section 3.3.5). This keeps GET and HEAD requests free of content, which
  some HTTP stacks, `fetch` among them, do not send. The Sealed Content
  inside has an empty Content.

Without a sealing key the content and the `content-type` field travel as
they are.

### The digest

Every request carries a `content-digest` field (RFC 9530, section 2) with
one member, `sha-512`, computed over the content as it travels: the
Encapsulated Request if the content is sealed, and the empty string if
there is no content.

### The signature

The covered components, in this order:

1. `"@method"` (RFC 9421, section 2.2.1)
2. `"@target-uri"` (section 2.2.2)
3. every field of the request by lowercase name, sorted by code unit. This
   always includes `"content-digest"`, and where present `"content-type"`
   and `"http-pq-encapsulation"`.

The signature parameters (section 2.3), in this order:

| Parameter | Type | Value |
| --- | --- | --- |
| `created` | Integer | Time of signing, seconds since the epoch |
| `expires` | Integer | `created` plus the validity, 60 seconds by default |
| `nonce` | String | 16 random bytes in base64url without padding (22 characters) |
| `keyid` | String | The key identifier of the client |
| `alg` | String | `ml-dsa-87` |
| `tag` | String | `http_pq/1` |

The signature base is created as in RFC 9421, section 2.5. The signature is
`HTTP_SIGN` of `ml-dsa-87`: ML-DSA-87 over the bytes of the signature base,
pure (no pre-hash), with the empty context string, in the hedged variant.
It is 4627 bytes long.

The request then carries, under the label `pq`:

```
Signature-Input: pq=("@method" "@target-uri" "content-digest" \
  "content-type");created=1796348580;expires=1796348640;\
  nonce="pXq0Vd8k1nJmY3o0c2FsdA";keyid="client-1";alg="ml-dsa-87";\
  tag="http_pq/1"
Signature: pq=:xKriy5low0dLvy9C...:
```

(Lines are wrapped here with `\` as in RFC 8792. The `Signature` field is
6177 characters long.)

## Accepting a request

A server performs these checks in this order. The first that fails ends the
processing, and the request is rejected with the reason in the right column
(a value of `PqFailure`).

| Step | Check | Reason on failure |
| --- | --- | --- |
| 1 | `Signature-Input` and `Signature` are present. | `missingSignature` |
| 2 | Both parse as Dictionaries (RFC 9421, section 3.2, steps 1 to 3). | `malformedMessage` |
| 3 | Exactly one member of `Signature-Input` is an Inner List whose `tag` parameter is the String `http_pq/1`. Other signatures are ignored. | `missingSignature` if none, `malformedMessage` if several |
| 4 | `Signature` has a Byte Sequence under the same label. | `malformedMessage` |
| 5 | `alg` is absent or the String `ml-dsa-87` (section 3.2, step 6). | `invalidSignature` |
| 6 | `created` and `expires` are Integers, `keyid` is a String, `nonce` is a String. | `malformedMessage` |
| 7 | The covered components include `"@method"`, `"@target-uri"` and `"content-digest"`, each without parameters. | `insufficientCoverage` |
| 8 | Time window: `expires > created`, `expires - created` is at most 5 minutes, `created <= now + 60 s`, `expires > now - 60 s`. All three limits can be configured. | `outsideTimeWindow` |
| 9 | `keyid` names a configured client key. | `unknownKey` |
| 10 | The signature base can be created from the received message (section 2.5), the signature is 4627 bytes long and verifies. | `malformedMessage` if a covered component cannot be resolved, otherwise `invalidSignature` |
| 11 | The `sha-512` member of `content-digest` is a Byte Sequence equal to SHA-512 of the received content. | `digestMismatch` |
| 12 | The pair of `keyid` and `nonce` was not seen before. It is recorded until `expires` plus the clock skew. | `replayed` |
| 13 | Sealing, see below. | `sealingRequired`, `malformedMessage`, `unknownKey`, `openFailed` |

From step 13 on, the server looks only at fields that the signature covers
without parameters. Every other field of the received request is dropped
and never reaches the application.

Step 13 in detail:

- If a covered `http-pq-encapsulation` field is present: the request must
  have no content and no covered `content-type` of
  `application/x.http-pq-req`, and the field must be a Byte Sequence.
  Otherwise the request is malformed. The Byte Sequence is the Encapsulated
  Request.
- Else, if the covered `content-type` is exactly
  `application/x.http-pq-req`: the content is the Encapsulated Request.
- Else the request is not sealed. It is rejected with `sealingRequired` if
  the server requires sealing, which is the default when it has a sealing
  key.

An Encapsulated Request is opened as in RFC 9458, section 4.3, with the
`info` shown above, built from the public key of the client found in step
9. It is malformed if it is shorter than 1591 bytes or if its three HPKE
identifiers are not `0x0042`, `0x0002`, `0x0002`. An unknown key identifier
gives `unknownKey`. A decryption failure, or Sealed Content whose media type
length exceeds the plaintext or whose media type is not printable ASCII,
gives `openFailed`.

The application then sees the method, the address, the opened content, the
covered fields, and a `content-type` equal to the Media Type if that is not
empty.

## A protected response

### Sealing the content

If the request was sealed and the response has content, the content and the
`content-type` field are sealed as Sealed Content (same layout as above)
into an Encapsulated Response with the layout of RFC 9458, section 4.2:

```
Encapsulated Response {
  Nonce (8 * 32),
  AEAD-Protected Sealed Content (..),
}
```

built as in RFC 9458, section 4.4, with `max(Nn, Nk) = 32`:

```
secret = context.Export("http_pq/1 response", 32)
response_nonce = random(32)
salt = concat(enc, response_nonce)
prk = Extract(salt, secret)
aead_key = Expand(prk, "key", 32)
aead_nonce = Expand(prk, "nonce", 12)
ct = Seal(aead_key, aead_nonce, "", sealed_content)
enc_response = concat(response_nonce, ct)
```

`context` is the HPKE context of the request and `enc` its encapsulated
key. Extract and Expand are HKDF with SHA-384. The `content-type` field of
the response becomes `application/x.http-pq-res`.

A response without content is not sealed. Its fields are signed and
readable. A response to a request that was not sealed is not sealed.

### The digest

As for a request: `content-digest` with `sha-512` over the content as it
travels, also when there is none.

### The signature

The covered components, in this order:

1. `"@status"` (RFC 9421, section 2.2.9)
2. every field of the response by lowercase name, sorted, which always
   includes `"content-digest"`
3. `"@method";req`
4. `"@target-uri";req`
5. `"content-digest";req`
6. `"signature-input";req;key="pq"`

The last four are components of the request (section 2.4). The sixth is the
member of the `Signature-Input` field of the request under the label of the
request signature (section 2.1.2): its covered components and its
parameters, the nonce among them. RFC 9421, section 7.3.7 describes
covering the fields of an existing signature. It ties the response to one
request, which is why a response carries no nonce of its own.

The signature parameters are `created`, `expires` (60 seconds later by
default), `keyid` (of the server), `alg` and `tag`, with the values
described for a request. The algorithm is the same.

```
Signature-Input: pq=("@status" "content-digest" "content-type" \
  "@method";req "@target-uri";req "content-digest";req \
  "signature-input";req;key="pq");created=1796348580;\
  expires=1796348640;keyid="server-1";alg="ml-dsa-87";tag="http_pq/1"
```

The status code is from 200 to 599.

## Accepting a response

A client performs these checks in this order, with the request as it sent
it at hand:

| Step | Check | Reason on failure |
| --- | --- | --- |
| 1 to 6 | As steps 1 to 6 for a request, without the requirement of a nonce. | as there |
| 7 | The covered components include `"@status"`, `"content-digest"`, `"@method";req`, `"@target-uri";req`, `"content-digest";req` and `"signature-input";req;key="pq"`. | `insufficientCoverage` |
| 8 | Time window: `expires > created`, `created <= now + 60 s`, `expires > now - 60 s`. | `outsideTimeWindow` |
| 9 | The signature base can be created from the response and the request, and the signature verifies under the pinned public key of the server. The `keyid` of a response is not used to choose a key. | `malformedMessage`, `invalidSignature` |
| 10 | The digest matches the received content. | `digestMismatch` |
| 11 | If the covered `content-type` is exactly `application/x.http-pq-res`: the content opens with the keys of the request. Else, if the request was sealed, the response has no content. | `openFailed`, `sealingRequired` |

As on the server, only covered fields reach the application.

## Replay protection and time

A request is accepted once. The server remembers the pair of key identifier
and nonce from the moment the signature and the digest have been verified
until the signature has expired, including the clock skew. A request that
fails an earlier check does not use up its nonce.

The store of nonces is an interface. The default keeps them in the memory
of one process, holds at most 100000 and refuses new requests when it is
full. Several processes need a shared store. After a restart of a process
with the default store, a request accepted before the restart can be
replayed until it expires, at most 6 minutes later with the default
limits.

Clocks must agree within the clock skew plus the validity. Both sides use
the system clock.

## Failures

A rejected message produces one exception type, `PqException`, with one of
the reasons named above or `transport` for a failed HTTP exchange. The
functions that read data from the network (the Structured Fields parser,
Base64, the signature fields, the digest field, the sealed formats) return
a "no" value or throw `PqException` for every input. They do not throw
anything else. `test/fuzz_test.dart` checks this.

The adapter for `dart:io` answers a rejected request with an empty response
that carries no signature: 401 for the reasons `missingSignature`,
`insufficientCoverage`, `unknownKey`, `invalidSignature`,
`outsideTimeWindow` and `replayed`, 413 for content above the configured
limit, 400 otherwise. The reason is given to a
callback on the server and not to the client. A client that receives such a
response reports `missingSignature` and names the status code.

## Deviations

Everything in which this package does less than, or differs from, the
standards it builds on.

HTTP Message Signatures (RFC 9421):

1. The derived component `@query-param` (section 2.2.8) is not supported.
   A signature that covers it is rejected.
2. The component parameters `sf` (section 2.1.1), `bs` (section 2.1.3) and
   `tr` (section 2.1.4) are not supported. Only `req` and `key` are. A
   signature that uses another parameter is rejected.
3. The only algorithm is `ml-dsa-87`. A signature whose `alg` names
   anything else is rejected, and the algorithm is never taken from the
   key.
4. `@target-uri`, `@path` and `@query` are computed from a Dart `Uri`, which
   normalizes what it parses: it lowercases the scheme and the host, drops
   a default port, removes dot segments, uppercases the hexadecimal digits
   of percent-encodings and decodes percent-encodings of unreserved
   characters. Both sides of this package do the same, so they agree. An
   implementation that signs the bytes of the request line without that
   normalization can disagree for unusual addresses.
5. A component value that contains a carriage return is rejected, in
   addition to the line feed that section 2 of the RFC forbids. Obsolete
   line folding (section 2.1, step 3) is not handled, since the HTTP
   stacks used here do not deliver folded lines.
6. The package requires more than the RFC: `created`, `expires`, `keyid`
   and `tag`, for requests also `nonce`, and the coverage listed above.
   `expires` is optional in the RFC.
7. `Accept-Signature` (section 5) is not implemented.
8. Trailer fields cannot be signed.
9. A response covers `"signature-input";req;key="<label>"` with the label
   the server found on the request. If an intermediary renames that label
   or rewrites the `Signature-Input` field, the client cannot verify the
   response. The client expects the label `pq`, which it wrote.
10. A message is only looked at through this package's own signature. Other
    signatures on the message are neither verified nor removed.

Digest Fields (RFC 9530):

11. Only `Content-Digest` with `sha-512` is produced and checked. Other
    members are ignored. `Repr-Digest` and the `Want-` fields are not used.
    The digest is always required and always checked, where the RFC lets a
    recipient ignore it.

Oblivious HTTP (RFC 9458) and HPKE (RFC 9180):

12. The encapsulation is reused for another payload as section 4.6 of
    RFC 9458 allows, but the payload is not a binary HTTP message
    (RFC 9292). It is the Sealed Content defined above, so the method, the
    address and the other fields stay outside the encryption. There is no
    relay, no key configuration format (section 3) and no unlinkability.
13. The HPKE `info` is extended with the ML-DSA-87 public key of the
    signer. RFC 9458 ends `info` after the header. The addition follows the
    advice of RFC 9180, section 5.1.3 to put the identity of the sender
    into `info`: without it, another accepted client could put its own
    signature on a captured Encapsulated Request and receive a response
    that only it can open.
14. The media types are not registered, and the constant strings are not
    media types followed by `request` and `response`, which is the pattern
    the example in section 4.6 shows.
15. One HPKE ciphersuite. A request that names another is rejected.
16. A sealed request without content travels in a header field. RFC 9458
    has no such form.
17. HPKE is implemented for base mode only, with single-shot use of a
    context (one `Seal` per context) plus the exporter.

Structured Fields (RFC 9651):

18. The parser and the serializer implement the whole RFC, including Date
    and Display String, and pass the community test suite. Base64 decoding
    accepts missing padding and non-zero padding bits, as section 4.2.7
    says a parser should. No deviation is known.

HTTP itself:

19. Content codings are not handled. The digest is over the content as
    received, so a response that an intermediary compressed fails the
    check. The `dart:io` transport sends no `Accept-Encoding` and does not
    decompress. A browser decompresses on its own.
20. Redirects are not followed.
21. Informational (1xx) responses cannot be signed.
22. The adapter for `dart:io` rebuilds the address of a request from a
    configured origin plus the path and the query of the request line. A
    request line whose path starts with `//` is rebuilt differently from
    what the client signed, and the request is rejected.

## Test vectors

| What | Source | Where |
| --- | --- | --- |
| Signature base | RFC 9421, section 2.5 figure 1, section 2.4, section 2.1.2, section 2.2, appendix B.2.1 and B.2.3 to B.2.6 | `test/signature_test.dart` |
| `ml-dsa-87` | The deterministic conformance vector of https://c2sp.org/httpsig-pq@v1.0.1: seed, public key, signature base and signature | `test/signature_test.dart` |
| `Content-Digest` | The `sha-512` examples of RFC 9530 and of RFC 9421, appendix B.2 | `test/digest_test.dart`, `test/signature_test.dart` |
| Structured Fields | https://github.com/httpwg/structured-field-tests at commit d2631437, which RFC 9651, appendix B names: 1607 parsing and 555 serialization records | `test/structured_fields_suite_test.dart` |
| HPKE with this ciphersuite | draft-ietf-hpke-pq-04, appendix A.3 | `test/hpke_test.dart` |
| HMAC-SHA-384 | RFC 4231, test cases 1 to 7, and Project Wycheproof `hmac_sha384_test.json` (174 cases) | `test/hkdf_test.dart` |
| HKDF-SHA-384 | Project Wycheproof `hkdf_sha384_test.json` (83 cases) | `test/hkdf_test.dart` |
| Base64 | RFC 4648, section 10 | `test/base64_test.dart` |

The Wycheproof files are from https://github.com/C2SP/wycheproof at commit
c0cfeee0. RFC 5869 has no SHA-384 vectors, and no NIST vector set for
HKDF-SHA-384 was used.

The sealed formats are this package's own, so no outside vector exists
for them. Two things stand in:

- `test/sealing_test.dart` builds and opens them a second time from the
  HPKE and HKDF functions, following this document.
- `test/vectors/format_1_exchange.dart` holds three recorded exchanges of
  format 1 as JSON text: a sealed POST with its sealed response, a sealed
  GET whose sealed part travels in a field, and a signed POST that is not
  sealed. It gives the seeds of the three test keys, the time, the
  messages of the application and the messages on the wire.
  `test/format_vector_test.dart` opens the requests through `PqServer`
  and verifies and opens the responses with the keys the requests yield.
  The file was written once by `tool/record_exchange.dart`. Sealing and
  hedged signing are random, so the tool cannot write the same bytes
  twice, and an implementation is checked by opening the file, not by
  reproducing it.

Appendix B.2.2 of RFC 9421 uses `@query-param` and is expected to fail
(deviation 1). The signatures of the RFC examples are not checked, because
they use RSA, ECDSA, HMAC-SHA-256 and Ed25519.

## The freeze

Format 1 was frozen on 2026-12-04, with version 1.0.0 of the package.
These are the decisions taken then. Four of them concern things the
project does not control, and they are recorded as limits.

What the format is pinned to:

1. The HPKE KEM `0x0042` as draft-connolly-cfrg-hpke-mlkem-04 defines it,
   the reference of its IANA entry on 2026-12-03. The implementation
   reproduces the ML-KEM-1024 vector of draft-ietf-hpke-pq-04. If the RFC
   that follows defines the KEM differently, format 1 keeps the definition
   of revision 04 and the RFC's definition goes into a later format.
2. The key schedule of RFC 9180. draft-ietf-hpke-hpke was read at
   revision 06, which keeps it for HKDF-based ciphersuites. The same rule
   applies if the published revision differs.

What stays open and is not hidden by the version number:

3. Nobody outside the project has reviewed the composition (R-01 of the
   risk register). A flaw that a review finds cannot be fixed inside
   format 1. The fix would be a later format.
4. There is no second implementation. The format was checked against the
   standards under it, against the recorded exchange below and against
   itself.

What was decided about the names:

5. The two media types stay in the unregistered `x.` tree of RFC 6838.
6. The field name `Http-Pq-Encapsulation` stays. It has no entry in the
   HTTP Field Name Registry (RFC 9110, section 16.3.1).
7. The `tag` parameter is `http_pq/1`, and the two HPKE strings are
   `http_pq/1 request` and `http_pq/1 response`. The pre-releases wrote
   `0.1` in their place, which is the only difference on the wire.

What was decided about the content of the format:

8. A recorded exchange is published in
   `test/vectors/format_1_exchange.dart`: the seeds of the three test
   keys, a sealed request, its sealed response and what both open to.
   `test/format_vector_test.dart` opens it on every platform, so a change
   of the bytes that format 1 accepts fails a test.
9. Every deviation in [Deviations](#deviations) is part of format 1 as
   written. Lifting one that changes what a verifier accepts, such as
   supporting `@query-param`, is possible in a minor version only if
   messages that format 1 accepts today stay accepted and mean the same.
10. Format 1 has no forward secrecy for sealed content (R-03), no padding
    (R-13) and no streaming (R-15). Each of them would change the bytes,
    so each would come as a later format next to this one.

How a later format arrives:

11. The `tag` parameter of the signature selects the format. Every
    message of this package except a rejection is signed, so every message
    names its format before anything is opened. A later format gets a new
    tag, such as `http_pq/2`, and new HPKE strings. A version of the
    package that adds a format keeps accepting format 1 until the next
    major version, and its changelog says when format 1 goes away.

## Open points

Things this document cannot state as facts.

- The registry entry of HPKE KEM `0x0042` refers to revision 04 of an
  individual Internet-Draft. The implementation follows that revision and
  reproduces the ML-KEM-1024 vector of draft-ietf-hpke-pq-04. Whether the
  final RFC keeps the same construction is not known.
- draft-ietf-hpke-hpke (the revision of RFC 9180) was read at revision 06.
  It keeps the key schedule of RFC 9180 for HKDF-based ciphersuites, which
  is what this package implements. Later revisions were not read.
- No other implementation of this format exists, so its behavior was
  compared with the standards and their vectors only, never with a second
  implementation of the whole.
- The format was not reviewed by anyone outside the project.
