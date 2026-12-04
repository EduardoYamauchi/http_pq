# Security policy

## Status

This package is a pre-release. It has not been audited and is not FIPS
140-3 validated. The known risks are listed in
[doc/SECURITY_REVIEW.md](doc/SECURITY_REVIEW.md).

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub:
<https://github.com/EduardoYamauchi/http_pq/security/advisories/new>

Include what you found, how to reproduce it and which version is affected.
You should get a first answer within a week.

## Scope

In scope:

- Accepting a request or a response whose signed parts were changed, that
  was signed by a key that is not configured, that has expired or that was
  seen before.
- Accepting a response as the answer to a request it does not belong to.
- Sealed content that can be read or changed without the sealing key.
- A flaw in the wire format of [doc/PROTOCOL.md](doc/PROTOCOL.md), or
  behavior that differs from it or from the standards it cites.
- Input from the network that makes a parser throw anything other than the
  documented `PqException`, hang, or use memory without bound.
- Leaking key material or content through exceptions, logs or return
  values.
- Weak or misused randomness.

Known and documented, so not treated as vulnerabilities by themselves:

- Everything in the risk register: metadata that is signed but not sealed,
  no forward secrecy, key distribution left to the application, unsigned
  rejections, the limits of the default nonce store.
- Timing side channels that come from the Dart runtime, and key material
  that stays in memory after use.

A concrete attack that exploits one of these is still worth reporting.
Problems in the cryptographic primitives belong to package `cnsa`:
<https://github.com/EduardoYamauchi/cnsa/security/advisories/new>

## Supported versions

Only the latest published version receives fixes.
