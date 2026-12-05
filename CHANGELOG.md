# Changelog

pqshift follows [semantic versioning](https://semver.org). Before 1.0, minor versions may change rule
IDs, JSON fields and CLI flags; each such change is listed here. SARIF fingerprints and
`//pqshift:ignore` directives stay compatible.

## v0.1.0 (2026-12-05)

First release.

### Commands

- `scan`: inventory of quantum-vulnerable, classically weak and post-quantum cryptography, mapped to the
  NIST IR 8547 transition timeline. Output as text, JSON, SARIF 2.1.0 or a CycloneDX 1.6 CBOM.
- `impact`: SSA data-flow analysis from crypto sources to code that assumes classical sizes (fixed
  buffers, length checks and prefixes, constant slicing, database columns, validation tags, cookie,
  header and datagram limits). Text, JSON or SARIF with code flows.
- `plan`: ordered work items by phase (TLS, key establishment, signatures, unclassified keys, weak
  primitives), with effort sizes, deadlines, dependencies and rollout notes. Text, Markdown or JSON.
- `fix`: configuration rewrites in three safety classes (safe, compat, protocol) as a unified diff, or
  applied with `-w`.
- `verify`: build, vet, tests, effective GODEBUG, fix round trip, baseline ratchet and live TLS probes.
- `rules`, `version`.

### Coverage

- Go standard library (`crypto/...`, `crypto/tls` configuration, go.mod and `//go:debug` settings),
  `golang.org/x/crypto`, CIRCL, golang-jwt, go-jose, jwx, miekg/dns (DNSSEC), `crypto.Signer` and
  `crypto.Decrypter`, AWS KMS, Google Cloud KMS and Azure Key Vault clients.
- `//pqshift:ignore` suppression comments with justifications, in `.go` files and go.mod.

### Distribution

- GitHub Action that builds pqshift from its own source and uploads SARIF to code scanning.
- Release binaries for Linux, macOS and Windows (amd64 and arm64) with SHA-256 checksums.
