# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Kubernetes manifests (`*.yaml`, `*.yml`): cert-manager certificates, TLS
  groups and cipher suites of Traefik, Istio, Envoy Gateway and ingress-nginx,
  AWS load balancer policies, and the configuration files, certificates and
  keys inside ConfigMaps and Secrets. A gate with `-fail-on` may trip after the
  update.
- AWS CloudFormation templates in YAML and JSON, `cdk synth` output included:
  KMS, ACM and private CA keys, EC2 key pairs, and load balancer listeners
  whose TLS policy, named or default, has no ML-KEM hybrid.

## [0.6.0] - 2026-12-29

### Added

- Terraform and OpenTofu files (`*.tf`, `*.tofu`): `tls_private_key`, AWS KMS,
  ACM and private CA keys, Google Cloud KMS algorithms, Azure Key Vault keys
  and certificates, and AWS load balancer listeners whose TLS policy, named or
  default, has no ML-KEM hybrid. `.terraform` directories are skipped.
- JSON Web Token algorithms in every supported language: JOSE names such as
  `"RS256"` and `"ES256"`, and the constants of the common JWT libraries. A
  gate with `-fail-on medium` or stricter may trip after the update.
- Swift sources (`*.swift`): CryptoKit and swift-crypto keys, `SecKey`
  attributes and algorithms, CommonCrypto digests and ciphers, and
  CryptoSwift's digests and RSA keys.
- OpenSSH configuration (`sshd_config`, `ssh_config`, their `.d` drop-ins and
  `.ssh/config`): new rule PQC014 for key exchange without a post-quantum
  hybrid, plus 1024-bit groups, SHA-1, MD5, DSA, 3DES and RC4 in the
  algorithm lists.
- `-ssh host[:port]` probes live SSH servers and judges the algorithms they
  offer, without logging in.
- `-baseline report.json` leaves out the findings an earlier JSON report
  lists, so that `-fail-on` only reacts to new ones. Findings are matched
  without their line number. The GitHub Action has a `baseline` input.

### Fixed

- `pqscan -version` prints the module version when installed with
  `go install`, instead of `dev`.

## [0.5.0] - 2026-12-24

### Added

- Ruby sources (`*.rb`, `*.rake`, `*.gemspec`, `*.ru`): keys, signatures,
  key agreement, digests and ciphers from the `openssl` and `digest`
  standard libraries, with RSA and DH sizes read from literals.
- PHP sources (`*.php`, `*.phtml`): the `openssl`, `sodium` and `hash`
  extensions, `md5()` and `sha1()`, legacy `mcrypt` constants and phpseclib 3
  key generation.

## [0.4.0] - 2026-12-22

### Added

- `-format cyclonedx` writes a CycloneDX 1.6 cryptography bill of materials:
  one `cryptographic-asset` component per algorithm and rule, with every
  location as evidence. TLS groups and suites are `protocol` assets.
- Certificates in Java keystores (`*.jks`, `*.jceks`, `*.keystore`,
  `*.truststore`): private key entries through their certificate chain and
  trusted certificate entries, without the keystore password (#8).
- PKCS #12 files (`*.p12`, `*.pfx`): certificate and PKCS #8 key bags that
  are not password-encrypted. Encrypted parts are skipped (#8).
- Rust sources (`*.rs`): RustCrypto (`rsa`, `p256`/`p384`/`k256`,
  `ed25519-dalek`, `x25519-dalek`, `md-5`, `sha1`), ring and the `openssl`
  crate, with RSA key sizes read from literals.
- C# sources (`*.cs`): `System.Security.Cryptography` RSA, ECDSA, ECDH and
  DSA classes, RSA padding modes, MD5/SHA-1, DES/3DES and
  `HashAlgorithmName.MD5`/`SHA1`, with RSA key sizes read from literals.

## [0.3.0] - 2026-12-17

### Added

- Prebuilt binaries for Linux, macOS and Windows (amd64 and arm64) and a
  `checksums.txt` are attached to each published release by GoReleaser.
  CI builds a snapshot of every archive on each push (#10).
- `-tls host:port` probes live TLS endpoints: PQC013 when the endpoint
  stops at TLS 1.2 or refuses the `X25519MLKEM768` hybrid, and every
  certificate in the presented chain is classified. `-timeout` bounds each
  handshake, and the summary and JSON (`endpoints_probed`) count the
  endpoints (#6).

## [0.2.0] - 2026-12-16

### Added

- A composite GitHub Action (`uses: roei10101/pqscan@v0.2.0`) that builds
  the pinned version, uploads SARIF to code scanning and applies the
  `-fail-on` gate after the upload (#9).
- DER-encoded certificates (including chains written back to back) and
  keys in `*.der`, `*.cer`, `*.crt` and `*.key` files. Detectors can now opt
  in to binary files; the others still skip them (#8).
- C and C++ sources that call OpenSSL directly: RSA, EC, X25519, Ed25519,
  DH and DSA key generation (with literal modulus sizes), TLS group and
  cipher lists passed to `SSL_CTX_set1_groups_list` and
  `SSL_CTX_set_cipher_list`, and the legacy `EVP_md5`, `EVP_sha1`,
  `EVP_des_*` and `EVP_rc4` algorithms (#7).

## [0.1.0] - 2026-12-13

### Added

- Source detectors for Go, Python (pyca/cryptography, PyCryptodome, hashlib),
  JVM languages (JCA) and JavaScript/TypeScript (Node crypto, Web Crypto).
- TLS configuration checks for nginx, Apache httpd, HAProxy, OpenSSL and
  `java.security`: classical-only group lists, static RSA key exchange and
  broken ciphers.
- Key material inspection: X.509 certificates, PKCS #1/#8/SEC 1 keys, OpenSSH
  private keys and SSH public keys, including certificates valid past 2035.
- Thirteen rules (PQC001-PQC013) with NIST post-quantum recommendations
  (ML-KEM, ML-DSA, SLH-DSA).
- Text, JSON and SARIF 2.1.0 output; `-fail-on` exit-code gating.
- Inline suppressions with `pqscan:ignore [PQCnnn,...]`.

[Unreleased]: https://github.com/roei10101/pqscan/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/roei10101/pqscan/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/roei10101/pqscan/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/roei10101/pqscan/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/roei10101/pqscan/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/roei10101/pqscan/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/roei10101/pqscan/releases/tag/v0.1.0
