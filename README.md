# RFC3161 Time-Stamp Protocol (TSP) package for Go

[![Build & Test](https://github.com/digitorus/timestamp/workflows/Build%20&%20Test/badge.svg)](https://github.com/digitorus/timestamp/actions?query=workflow%3Abuild-and-test)
[![golangci-lint](https://github.com/digitorus/timestamp/workflows/golangci-lint/badge.svg)](https://github.com/digitorus/timestamp/actions?query=workflow%3Agolangci-lint)
[![CodeQL](https://github.com/digitorus/timestamp/workflows/CodeQL/badge.svg)](https://github.com/digitorus/timestamp/actions?query=workflow%3Acodeql)
[![codecov](https://codecov.io/gh/digitorus/timestamp/branch/main/graph/badge.svg?token=Z4OWc32fVI)](https://codecov.io/gh/digitorus/timestamp)
[![Go Reference](https://pkg.go.dev/badge/github.com/digitorus/timestamp.svg)](https://pkg.go.dev/github.com/digitorus/timestamp)

Time-Stamp Protocol (TSP) package for Go

#### General
The package timestamp implements the Time-Stamp Protocol (TSP) as specified in RFC3161 (Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)).

## Cryptographic support

| Function | Supported algorithms and behavior |
| --- | --- |
| RFC 3161 message imprint | SHA-256 by default. SHA-384 and SHA-512 are available through `RequestOptions.Hash`. SHA-1 remains recognized for compatibility with existing requests and tokens. |
| TSA certificate identifier | Responses use ESS SigningCertificateV2, with SHA-256, SHA-384, or SHA-512 selected from the imprint algorithm. |
| CMS timestamp signature | The provided `crypto.Signer` selects the signature family. The Go and PKCS#7 dependencies support RSA, ECDSA, Ed25519, and ML-DSA-44, ML-DSA-65, and ML-DSA-87. RSA-PSS uses the PKCS#7 signer's explicit signature algorithm interface. |
| Certificate chain | The caller supplies the TSA certificate and can embed its intermediates. Trust anchors and deployment trust policy belong to the verifier. |

### Operating with post-quantum signatures

An ML-DSA TSA signing key can issue a timestamp without an RSA, ECDSA, or Ed25519
signature. Provision a TSA signing certificate for that key and an ML-DSA
certificate chain, use a SHA-2 imprint selected for the required retention
period and security policy, and call `Timestamp.CreateResponseWithOpts` with
the ML-DSA signer. The CMS implementation selects the ML-DSA signature
identifier and the CMS digest required for pure ML-DSA. The imprint algorithm,
CMS signature, and certificate-chain signature algorithms are distinct
choices. [RFC 9882](https://www.rfc-editor.org/rfc/rfc9882.html)

`ParseResponse` checks the CMS signature when the token embeds certificates.
Applications still need to bind the response to the original request, establish
TSA trust, and enforce their signature and hash policy. This includes checking
the returned imprint, requested nonce and policy, binding the signer certificate
to the ESS certificate identifier, enforcing the timestamping certificate
profile, and checking the accepted chain. The parser permits classical algorithms
for interoperability and offers no PQ-only verification policy.
[Request-bound validation tracking issue](https://github.com/digitorus/timestamp/issues/23)

The package handles RFC 3161 objects. Deployments supply the transport, clock,
key protection, and trust and update mechanisms. Assess those dependencies as
part of any zero-legacy deployment claim. ML-KEM is a key-establishment
algorithm and applies at the transport layer when the deployment uses it. It
does not sign timestamp tokens. Composite signatures are outside the currently
tested timestamp paths.

### Crypto agility and maturity

Applications can choose the imprint with `RequestOptions.Hash` and rotate or
switch TSA keys through the existing `crypto.Signer` interface. Adding another
imprint algorithm requires a wire OID mapping and request and response tests.
Adding a signature family requires support in the signer, X.509, and CMS
layers and interoperability tests for the timestamp profile.

Level 5 of the [PKI Consortium PQC Maturity Model](https://pkic.org/wg/pqc/pqcmm/)
is a target. This review covers the Go library and its dependencies. The library
has no bundled TSA service or installer with a default cryptographic policy.

| PQCMM 1.1.0 criterion | Evidence and remaining work |
| --- | --- |
| [Level 3, Inventory and agility](https://pkic.org/wg/pqc/pqcmm/levels/3-advanced/) | The table above identifies library uses and the selection points. A release-scoped cryptographic inventory, component inventory, and evidence of algorithm changes and rollback are still needed. |
| [Level 4, Zero-legacy operation](https://pkic.org/wg/pqc/pqcmm/levels/4-managed/) | Tests issue and verify ML-DSA-44, -65, and -87 tokens with an ML-DSA TSA certificate and root. A match to the original request, enforced signature and chain policy, visible legacy use, a machine-readable CBOM, and evidence for the deployment dependencies are still needed. |
| [Level 5, Defaults and assurance](https://pkic.org/wg/pqc/pqcmm/levels/5-optimized/) | Existing callers retain their algorithm choices. A supported deployment needs PQC defaults with explicit legacy opt-in, performance requirements verified on its target environments, and independent implementation assurance. |

To reproduce the library benchmarks for request creation, response parsing, and
ML-DSA issuance and parsing, run:

```sh
go test -run '^$' -bench 'Benchmark(CreateRequest|ParseResponse|MLDSAResponse)$' -benchmem -count=5
```
