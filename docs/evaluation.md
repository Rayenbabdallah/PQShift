# Evaluation on 16 open-source Go projects

pqshift was run on 16 public Go projects that use cryptography heavily: TLS servers, ACME clients and CAs,
DNS, VPN and file-encryption tools, and crypto libraries. The goals were to find false positives and
missed cases on real code, to check that `fix` rewrites still build, and to measure run time. Findings
from the first pass were triaged by hand, the analyzers were fixed, and the corpus was run again. The
numbers below are from the final pass.

**Setup.** pqshift at the commit that added this file, Go 1.27.0, Windows 11 (amd64). Packages were
loaded with `GOOS=linux CGO_ENABLED=0`, since these are server projects (Windows loading hid some
Linux-only packages). Each project is a shallow clone of its default branch on 2026-12-05; the commit is
in the table. `scripts/corpus.sh` reproduces the run and `scripts/corpus_table.py` builds the table.
No project code was executed: pqshift only loads and type-checks code, and the `fix` check runs
`go build` and `go vet`.

## Results

| Project | Commit | Pkgs | Findings | High | Med | Low | Info | Impacts | Plan items | Fix hunks | scan s |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| FiloSottile/age | `27282b6` | 19 | 52 | 17 | 3 | 29 | 3 | 0 | 7 | 0 | 1.1 |
| FiloSottile/mkcert | `1c1dc4e` | 1 | 13 | 0 | 8 | 5 | 0 | 0 | 2 | 0 | 0.4 |
| WireGuard/wireguard-go | `b3bc704` | 12 | 2 | 2 | 0 | 0 | 0 | 0 | 1 | 0 | 0.5 |
| caddyserver/caddy | `23ef0d1` | 51 | 20 | 2 | 6 | 12 | 0 | 0 | 6 | 0 | 1.4 |
| cloudflare/cfssl | `e67926c` | 95 | 325 | 1 | 198 | 99 | 27 | 2 | 27 | 0 | 1.0 |
| coredns/coredns | `2f8e9a1` | 108 | 16 | 0 | 6 | 10 | 0 | 0 | 3 | 0 | 1.6 |
| gliderlabs/ssh | `909fa95` | 1 | 1 | 0 | 1 | 0 | 0 | 0 | 1 | 0 | 0.4 |
| go-acme/lego | `7133f73` | 512 | 74 | 0 | 34 | 21 | 19 | 0 | 14 | 0 | 3.6 |
| golang-jwt/jwt | `fbcecfe` | 4 | 94 | 0 | 29 | 54 | 11 | 0 | 4 | 1 | 0.6 |
| letsencrypt/boulder | `b639533` | 165 | 247 | 7 | 109 | 69 | 62 | 0 | 23 | 0 | 1.6 |
| miekg/dns | `5cb3c6e` | 2 | 42 | 0 | 23 | 19 | 0 | 0 | 2 | 0 | 0.5 |
| nats-io/nats-server | `e3ade0a` | 21 | 4 | 0 | 2 | 2 | 0 | 0 | 3 | 0 | 1.0 |
| pion/dtls | `aaa6c7c` | 53 | 120 | 13 | 41 | 51 | 15 | 4 | 11 | 0 | 0.8 |
| smallstep/certificates | `0626075` | 64 | 103 | 7 | 48 | 47 | 1 | 0 | 18 | 0 | 1.2 |
| smallstep/crypto | `b25aac1` | 53 | 383 | 12 | 213 | 125 | 33 | 0 | 26 | 0 | 1.0 |
| syncthing/syncthing | `76540b6` | 91 | 41 | 8 | 20 | 13 | 0 | 0 | 5 | 0 | 1.3 |
| **Total** | | 1252 | 1537 | 69 | 741 | 556 | 171 | 6 | 153 | 1 | |

Findings include low-severity inventory (key types in signatures, size constants) and info-level
post-quantum use (ML-KEM, ML-DSA). Impacts are size assumptions that the default targets (ML-KEM-768,
ML-DSA-65) break. `scan s` is wall time with a warm build cache. The first run on a cold cache took up
to 113 s (syncthing), and almost all of that was the build cache filling.

**Run time.** Every command finished in 0.4–4.5 s per project with a warm cache. The largest project,
go-acme/lego (512 packages), took 3.6 s for `scan` and 4.4 s for `impact`.

**Readiness.** Across the 16 projects, `plan` counted 992 crypto sites (calls and values, not types).
Of these, 96 (10%) are already post-quantum or hybrid, mostly ML-DSA in boulder, cfssl, lego and
smallstep/crypto. 676 are quantum-vulnerable, 104 classically weak, and 116 use an algorithm chosen at
runtime (generic key parsing, `crypto.Signer`). The 153 plan items split S 64, M 32, L 28, XL 29.

## Impacts

The final pass reports 6 impacts. All of them are real:

- **pion/dtls (4):** the DTLS 1.2 ECDHE key exchange writes the public key behind a one-byte length
  (`message_client_key_exchange.go`, `message_server_key_exchange.go`, `handshakecrypto/crypto.go`).
  An ML-KEM-768 share (1184 bytes) does not fit. As in Go's own TLS stack, post-quantum key exchange
  needs a protocol version with a wider field (DTLS 1.3).
- **cloudflare/cfssl (2):** the same one-byte ECDHE length in its vendored copy of Go's TLS 1.2 code
  (`scan/crypto/tls/key_agreement.go`).

The first pass reported 13. The other 7 were false positives, all from one cause: a `[]byte` struct
field shared by several algorithms. age stores every recipient's wrapped key in `Stanza.Body`, and
smallstep/crypto decodes every PEM type into `pem.Block.Bytes`. The analysis tracks fields per field,
not per object, so an RSA ciphertext seemed to reach X25519's `len(body) != 32` checks. `impact` now
drops a sink when no classical size of the asset passes it either, because such a path cannot be taken
today. That removed all 7 and none of the true positives. `testdata/impact/envelope` covers it.

## Findings

Every non-type finding in six projects was checked by hand: age, mkcert, wireguard-go, miekg/dns,
coredns and gliderlabs/ssh (65 findings). Targeted samples were checked in the others: cipher-suite
lists, weak hashes, and the go-directive check. No finding pointed at code that does not use the
reported algorithm. The review found three severity problems, one library whose crypto use was missed,
and two usability problems in `fix`:

| Issue | Example | Change |
|---|---|---|
| Size constants rated as operations | 12 `curve25519.ScalarSize`/`PointSize` references were **high** in age | Integer constants named `*Size*` are inventory (**low**). Algorithm selectors such as `crypto.SHA1` stay as they are. |
| SHA-1 used as a certificate key identifier | mkcert's `SubjectKeyId` (RFC 5280 §4.2.1.2) | **low** when the function sets `SubjectKeyId`/`AuthorityKeyId` |
| Old go directive in a library | golang-jwt's `go 1.21` was **high**, but its only binary does not use TLS | **high** only when a main package depends on `crypto/tls` (checked with a names-only `go list -deps`), otherwise **medium** |
| DNSSEC through miekg/dns not detected | coredns signs zones with `RRSIG.Sign` | New `PQ-DNSSEC-*` rules. The plan says "Prepare DNSSEC signing" rather than suggesting ML-DSA, because no post-quantum DNSSEC algorithm is standardized. |
| `fix` gave an unhelpful reason for cipher suites outside `tls.Config` | smallstep's name→ID table, syncthing's package-level list | The skip reason now says where the suite is and what to do. |
| `fix` refused a whole module when one package did not type-check | boulder (PKCS#11 needs cgo), syncthing (generated assets) | Only the broken packages are skipped, with a reason. |

Three projects have a go directive below 1.24: mkcert (1.18), wireguard-go (1.23) and gliderlabs/ssh
(1.20). None of them was flagged for it, which is correct, because none of their packages uses TLS.
wireguard-go's HTTP examples are `//go:build ignore`.

Some findings are correct but noisy:

- **Vendored copies of the standard library.** 37 of cfssl's 46 weak-hash findings are in its fork of
  Go's crypto packages (`scan/crypto/...`). Leave such directories out of the package patterns, or
  suppress them.
- **Protocol-mandated algorithms.** DNSSEC (RSASHA1, NSEC3's SHA-1), TSIG HMAC-SHA1, and TLS 1.0/1.1
  PRFs are flagged as written. Whether to keep them is a protocol decision; `//pqshift:ignore` with a
  reason records it.

## Library and KMS rules

The JOSE (go-jose, jwx), `crypto.Signer` and cloud KMS rules were added after the first review, to
cover code where the key or the algorithm lives in a library or a key service. On the corpus 139
findings carry the new rule IDs. 10 of them share a line and an algorithm with an existing finding and
merged with it, so the total grew by 129. All 139 were checked:

- **JOSE (15, medium):** ACME request signing in lego and boulder (`RS256`, `ES256`), and boulder's
  table of accepted JWS algorithms.
- **`crypto.Signer`/`crypto.Decrypter` (18, low):** signing in TLS and DTLS handshakes (cfssl's TLS
  fork, pion/dtls), golang-jwt's EdDSA and ML-DSA methods, miekg/dns, and smallstep's KMS signer
  wrapper. The algorithm is the key's, so these are reported for classification.
- **KMS key specs and algorithms (106):** smallstep/crypto maps its key types to AWS KMS, Cloud KMS and
  Azure Key Vault specs. 95 classical entries are medium, and 11 ML-DSA, ML-KEM and X-Wing entries
  are info. These are mapping tables, so each is real inventory, but they add volume.

smallstep calls the KMS clients through its own interfaces, which it mocks in tests. The client-method
rules (`PQ-KMS-KEY`) match calls on the SDK types, so they did not fire there; the key-spec constants
still identify the algorithms. The rules were written from the SDKs' sources (AWS SDK for Go v2 KMS
v1.63, Cloud KMS v1.37, azkeys v1.6, go-jose v4.1) and are tested on stubs in `testdata/libs`.

## fix

`fix -include all` found one rewrite in the corpus: `godebug tlsmlkem=1` in golang-jwt's go.mod. That
module builds and vets before and after the rewrite, and a second run changes nothing. 12 of the 16
projects use go 1.24 or later, and none hard-codes a classical-only `CurvePreferences` (caddy and
nats-server build it from configuration, reported as `PQ-TLS-CURVES-DYNAMIC`). Go's hybrid default is
therefore already on. Of the other four, only golang-jwt uses TLS.
`fix` skipped 15 static-RSA cipher suites and gave a reason for each:

- 7 in a name→ID lookup table (smallstep/certificates);
- 5 in a package-level list copied into `CipherSuites` (syncthing `lib/tlsutil`);
- 3 in a package that does not type-check without generated code (syncthing `strelaypoolsrv`).

The rewrites themselves are tested more thoroughly in `internal/fix`. Each rewrite is applied to
fixture modules, which must then type-check, rescan clean and stay unchanged on a second run.

## Limits of this evaluation

- **Precision is checked; recall is not.** The corpus has no ground truth for missed crypto. Known
  blind spots are a project's own interfaces around crypto or KMS clients (`crypto.Signer` and
  `crypto.Decrypter` themselves are covered), reflection, and crypto libraries without rules. Impact
  results are a lower bound.
- **Effort sizes are not calibrated.** Points come from stated weights (a call site 2, a wire format 8),
  not from measured migration time. Use them to rank work, not to estimate it.
- **Coverage gaps.** Packages that do not type-check under `GOOS=linux CGO_ENABLED=0` (boulder's PKCS#11
  code, syncthing's asset-dependent packages) were analyzed only partly. pqshift reports them as load
  warnings.
- **Single snapshot.** Each project was analyzed at one commit on one day, by the people who wrote
  pqshift.
