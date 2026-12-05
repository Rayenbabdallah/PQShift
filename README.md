# pqshift

**pqshift finds quantum-vulnerable cryptography in Go code and maps every finding to the NIST
post-quantum transition timeline** ([NIST IR 8547](docs/nist-ir-8547.md), final, October 2026).

It uses type-checked analysis (`go/types`), not text matching. Renamed imports, method calls on crypto
types, constants passed by value and third-party wrappers are all resolved to the real symbol.

```
$ pqshift scan ./...
HIGH    transport/tls.go:12:3  TLS key exchange
        tls.Config.CurvePreferences allows only quantum-vulnerable groups: CurveP256, X25519.
        in Legacy · crypto/tls.Config.CurvePreferences
        NIST: deprecated after 2030 · disallowed after 2035 · federal high-value systems by 2030-12-31 · ...
        fix: Leave CurvePreferences nil (Go defaults include X25519MLKEM768) or list tls.X25519MLKEM768 first.
```

## Status

**v0.1, a preview.** All five commands work: `scan` → `impact` → `plan` → `fix` → `verify`. They have
been run on 16 open-source Go projects ([evaluation](docs/evaluation.md)). Until 1.0, rule IDs, JSON
fields and CLI flags may change between minor versions; [CHANGELOG.md](CHANGELOG.md) lists every change.
SARIF fingerprints and `//pqshift:ignore` directives are kept stable, so code-scanning alerts and
suppressions survive upgrades.

| Command | What it does | Status |
|---|---|---|
| `scan` | Inventory crypto use; text, JSON, SARIF 2.1.0 or CycloneDX 1.6 CBOM | ✅ |
| `impact` | Trace keys, ciphertexts and signatures to code that assumes their size (buffers, DB columns, wire formats); text, JSON or SARIF | ✅ |
| `plan` | Order the work by harvest-now-decrypt-later exposure and effort; text, Markdown task list or JSON | ✅ |
| `fix` | Automated rewrites by safety class: TLS config, Go's `tlsmlkem` setting, HPKE DHKEM → hybrid KEM | ✅ |
| `verify` | Build, vet, tests, effective GODEBUG, fix round-trip, baseline ratchet, live TLS probes | ✅ |

## Install

Download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/Rayenbabdallah/crypto/releases) (`checksums.txt` lists the SHA-256
of each archive), or build from source with Go 1.27 or later:

```
git clone https://github.com/Rayenbabdallah/crypto pqshift
cd pqshift && go build -o pqshift ./cmd/pqshift
```

## Quickstart

Run these in the root of a Go module (anything `go build ./...` works in). `scan`, `impact`, `plan` and
`fix` only load and type-check your code; they never run it.

**1. Get the work plan.** This is the best first view of a codebase. It runs `scan` and `impact` and
groups the results into ordered work items with deadlines:

```
pqshift plan ./...
pqshift plan -format markdown -o pq-plan.md ./...     # as a GitHub task list
```

**2. Read the findings behind it.** Start with the urgent ones; text output hides only `info` (post-quantum
use) by default:

```
pqshift scan -min-severity high ./...      # harvest-now-decrypt-later exposure first
pqshift scan -min-severity medium ./...    # every operation to migrate, without key types and sizes
pqshift scan -format cbom -o cbom.json ./...   # the full inventory as a CycloneDX 1.6 CBOM
```

**3. See what breaks when sizes grow.** ML-KEM and ML-DSA keys and signatures are often 10 to 50 times
larger than what they replace:

```
pqshift impact ./...
```

**4. Apply the safe fixes.** `fix` handles configuration only (TLS settings, Go's `tlsmlkem` default,
HPKE KEM choice). Most migration work is code and protocol changes that `plan` describes:

```
pqshift fix ./...        # review the diff
pqshift fix -w ./...     # apply it
```

**5. Record decisions** where a finding is intentional, so it stops coming back:

```go
sum := md5.Sum(body) //pqshift:ignore PQ-WEAK-HASH -- HTTP ETag, not a security boundary
```

**6. Guard it in CI.** Save a scan as a baseline and fail on regressions, or use the
[GitHub Action](#ci-and-code-scanning):

```
pqshift scan -format json -o pq-baseline.json ./...
pqshift verify -baseline pq-baseline.json ./...
```

`verify` runs `go build`, `go vet` and `go test`, so unlike the other commands it **does** execute your
code's tests.

## What `scan` detects

- **Quantum-vulnerable public-key crypto:** RSA, ECDSA, EdDSA, ECDH/X25519, DSA, `crypto/elliptic`,
  HPKE DHKEM, NaCl box, X.509 signing and key serialization, SSH key algorithms, JWT (`golang-jwt`, any
  major version), JOSE (`go-jose` and `jwx` JWS and JWE algorithms), DNSSEC (`miekg/dns`). Key
  establishment is **high** (harvest-now-decrypt-later);
  signatures are **medium**. Types and size constants (`ed25519.SignatureSize`) are **low**: inventory,
  not operations.
- **TLS configuration:** `CurvePreferences` without a hybrid ML-KEM group, `MaxVersion` below TLS 1.3, and
  static-RSA cipher suites.
- **Go's post-quantum defaults:** a `go` directive below 1.24 (which sets `GODEBUG tlsmlkem=0` and turns off
  `X25519MLKEM768`) and explicit `tlsmlkem=0` in go.mod or `//go:debug`. These are easy to miss: on an old go
  line, a new toolchain still disables PQ TLS.
- **Weak classical primitives** NIST disallows by 2030: MD5, SHA-1, 112-bit hashes, DES/3DES, RC4.
  AES-128 and SHA-256 are deliberately **not** flagged; NIST rates them post-quantum Category 1+. SHA-1
  that derives a certificate key identifier (RFC 5280 §4.2.1.2) is **low**, since it is not a security
  function.
- **Keys held elsewhere:** signing and decryption through `crypto.Signer`/`crypto.Decrypter` (often an
  HSM or KMS key) and through the AWS KMS, Google Cloud KMS and Azure Key Vault clients. The key's type
  decides the algorithm, so these are reported for classification. KMS key specs and algorithm
  identifiers in code (`types.KeySpecEccNistP256`, `kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256`) are
  classified directly, including the post-quantum ones (`KeySpecMlDsa65`, `PQ_SIGN_ML_DSA_65`).
- **Post-quantum and hybrid usage** (ML-KEM, ML-DSA, hybrid HPKE/TLS, CIRCL, KMS ML-DSA/ML-KEM keys) as
  `info`, for the inventory.

`pqshift rules` lists every rule.

## What `impact` finds

Swapping the crypto call is the easy part of a migration. An ML-DSA-65 signature is 3309 bytes where
Ed25519's is 64; an ML-KEM-768 key share is 1088–1184 bytes where X25519's is 32. What breaks is the code
around the call: a `[64]byte`, a `len(sig) == 64` check, a one-byte length prefix, a `VARCHAR(128)`
column, a cookie, often several functions and packages away.

`impact` runs a forward data-flow analysis over SSA (`golang.org/x/tools/go/ssa`). It starts at every
call that produces a quantum-vulnerable signature, public key, ciphertext or certificate and follows the
bytes through assignments, calls and returns, struct fields, closures and size-changing encodings
(base64, hex). It reports each place where the post-quantum replacement will not fit:

```
BREAKS  store/models.go:13:38  PQ-IMPACT-COLUMN
        stored in a field limited to 128 by gorm:"type:varchar(128)"
        ECDH public key (64–266 B) → ML-KEM-768 key share: ≥ 2176 B as hex
        from kex/kex.go:21:31 crypto/ecdh.PublicKey.Bytes in Register
        path kex/kex.go:21 → :22 → store/models.go:12
        fix: Widen the column (or use TEXT/BLOB) and add a schema migration.
```

| Rule | Size assumption |
|---|---|
| `PQ-IMPACT-ARRAY` | conversion to a fixed-size array (`[64]byte(sig)`, which panics) |
| `PQ-IMPACT-COPY` | `copy` into a fixed-size buffer (silent truncation) |
| `PQ-IMPACT-LENCHECK` / `LENMAX` | `len(x)` compared with a constant (`== 64`, `> 255`) |
| `PQ-IMPACT-LENPREFIX` | `len(x)` narrowed to `uint8`/`uint16` for a length prefix |
| `PQ-IMPACT-SLICE` / `OFFSET` | constant slice bounds and fixed-offset parsing (`b[:32]`, `b[65:]`) |
| `PQ-IMPACT-COLUMN` / `VALIDATE` | struct tags: gorm/sql/xorm/bun `size:N`, `varchar(N)`, `binary(N)`; `validate:"len=N"` |
| `PQ-IMPACT-COOKIE` / `HEADER` / `DATAGRAM` | practical limits: 4 KB cookies, 8 KB headers, 1232-byte UDP datagrams |

Sizes come from the target you choose (`-sig`, `-kem`), so the answer changes with the scheme: SLH-DSA
signatures overflow an 8 KB header that ML-DSA fits in, while its 32-byte public keys fit a column that
ML-DSA's do not. Each impact says whether the limit **hard-codes the classical size** (`== 64` for
Ed25519), which marks code written for one algorithm rather than a generous bound.

Run on the Go standard library, `impact` reports two sinks: the one-byte public-key length in TLS 1.2
ECDHE (`crypto/tls/key_agreement.go`). That is why post-quantum key exchange in TLS needs TLS 1.3.

Limits: interface method calls and reflection are not followed, and library code is modeled by tables,
so the results are a lower bound. Every reported impact comes with a concrete path. Struct fields are
tracked per field, not per object, so a generic `Body []byte` shared by several algorithms merges their
flows. `impact` drops any sink the classical value could not pass either (a `len(body) != 32` check on a
path that carries an RSA ciphertext), since such a path is not taken today.

## What `plan` produces

`plan` runs `scan` and `impact` on the same code and turns the results into ordered work items, one per
workstream and package:

| Phase | Exposure | Contents |
|---|---|---|
| 1. Turn on post-quantum TLS | harvest-now-decrypt-later | `go` directive, `tlsmlkem`, `tls.Config` (configuration only) |
| 2. Key establishment | harvest-now-decrypt-later | ECDH, X25519, RSA key transport, HPKE DHKEM, NaCl box |
| 3. Signatures | forgery | RSA, ECDSA, EdDSA, DSA, X.509, JWT, SSH |
| 4. Keys of unknown use | unknown | keys whose role cannot be told statically |
| 5. Weak classical primitives | classical | MD5, SHA-1, 112-bit hashes, DES/3DES, RC4 |

Key establishment comes before signatures because recorded traffic can be decrypted later, while a
signature can only be forged once a quantum computer exists. Within a phase, cheaper items come first.
Keys of unknown use join their package's key-establishment or signature item when there is one.

Each item carries an effort size, its NIST deadline, what it depends on (`tls.Config` fixes do nothing
until the go directive allows ML-KEM), the files its size impacts reach, the fix, and rollout notes
(verifiers before signers, schema before data, versioned wire formats):

```
  2.2  [XL] Replace ECDH and RSA key establishment with ML-KEM-768
            example.com/impact/kex · HIGH · ECDH, RSA
            sites    kex/kex.go:17, :21, :26, :27, :37, :38
            sinks    kex/kex.go:33 SLICE · :33 OFFSET · :43 COLUMN · store/models.go:13 COLUMN · :13 COLUMN
            also     store/models.go
            effort   4 call sites to replace, 2 declarations whose key type changes, 1 size assumption in code,
                     1 wire-format field that peers parse, 3 storage schema limits (45 points)
            due      2030-12-31 (4.1 years) · NIST IR 8547 Table 4
            rollout  Wire formats change: version the format or negotiate it, because old and new peers will coexist.
            rollout  Storage changes: migrate the schema before the first post-quantum value is written.
```

Effort is a heuristic, not a measurement. Every point has a stated reason, and `-format json` lists the
weights: a configuration value is 1 point, a call site 2, a size assumption in code 3, a transport limit
5, a wire-format field or storage schema limit 8. Sizes are S ≤ 4, M ≤ 12, L ≤ 30, and XL above that.
`-format markdown` writes the plan as a GitHub task list with one checkbox per item and per sink.

## What `fix` rewrites

`fix` covers configuration, not migration. In the 16-project evaluation it had one rewrite to make,
because well-maintained projects already use Go's post-quantum TLS default; the remaining work was code
and protocol changes, which `plan` lays out. `fix` rewrites the findings that have a mechanical fix. It prints a unified diff (`git apply`-compatible)
and writes nothing unless you pass `-w`. Every rewrite comes from a scan finding and has a safety class:

| Class | Rule | Rewrite |
|---|---|---|
| safe | `PQ-TLS-CURVES` | add the hybrid for each classical group in `CurvePreferences` (`X25519` → `X25519MLKEM768`, P-256 → `SecP256r1MLKEM768`, P-384 → `SecP384r1MLKEM1024`, as the module's go version allows) |
| safe | `PQ-TLS-MAXVERSION` | raise `MaxVersion` to `tls.VersionTLS13` |
| safe | `PQ-GO-TLSMLKEM`, `PQ-GO-GODEBUG` | remove `tlsmlkem=0`; below go 1.24, add `godebug tlsmlkem=1` to go.mod |
| compat | `PQ-TLS-RSA-KEX` | remove static-RSA cipher suites |
| protocol | `PQ-HPKE-DHKEM` | `hpke.DHKEM(ecdh.X25519())` → `hpke.MLKEM768X25519()` (P-256 and P-384 too) |

**safe** rewrites add post-quantum protection and remove nothing: crypto/tls ignores the order of
`CurvePreferences` and negotiates a hybrid only with peers that support one. **compat** rewrites remove
legacy options that old peers may depend on. **protocol** rewrites still compile, but peers must switch at
the same time and stored keys must be regenerated. Only safe rewrites run by default; add others with
`-include compat`, `-include protocol` or `-include all`.

`fix` sets `godebug tlsmlkem=1` instead of raising the go directive, because raising the go directive also
changes other GODEBUG defaults and language semantics. It skips what it cannot rewrite safely and says why,
for example a `CurvePreferences` list that is built at runtime, an HPKE KEM over P-521 (no hybrid exists),
or a package that builds DHKEM keys from ecdh keys. Packages that do not type-check (missing generated
code, a cgo dependency) are skipped and listed, and the rest of the module is still fixed. A `crypto/ecdh` import the rewrite leaves unused is removed, and files that were
gofmt-clean stay gofmt-clean. Moving ECDH code to ML-KEM, or signatures to ML-DSA, changes protocols and
data formats. That work is in the plan, not in `fix`.

The tests apply each rewrite to a copy of the fixtures, then type-check and rescan the result. The findings
must be gone, and a second run must change nothing.

## What `verify` checks

`verify` runs after migration work (or in CI) and exits 1 if any check fails:

| Check | Fails when |
|---|---|
| `typecheck`, `build`, `vet`, `test` | the code no longer type-checks, builds, vets or passes `go test` (`vet` catches `tls.X25519MLKEM768` used under a go directive that is too old) |
| `godebug` | a main package that uses crypto/tls has `tlsmlkem=0` in its effective defaults (`go list`'s `DefaultGODEBUG`: the go directive, go.mod `godebug` and `//go:debug` together) |
| `fix` | `pqshift fix` still has safe rewrites to make, so the fixes were not applied or are not idempotent |
| `baseline` | quantum-vulnerable, weak or undecided crypto appears that a saved scan did not have (a ratchet: progress passes, regressions fail) |
| `probe host:port` | a live endpoint does not negotiate a hybrid group when offered only `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` |

`impact` results are reported as a warning, because size assumptions are expected while a migration is
under way. A probe that fails runs a second, classical handshake, which separates "no post-quantum
support" from "unreachable" and names what the server does negotiate. A probe also reports the
certificate's key type, because hybrid key exchange protects the session but not the certificate's
signature. Probes only inspect the handshake and send no data.

```
pqshift scan -format json -o before.json ./...
pqshift fix -w ./...
pqshift verify -baseline before.json -probe staging.example.com ./...
```

## Suppressing findings

A `//pqshift:ignore` comment suppresses findings on its own line, or on the next line when the comment
stands alone. Name rules to suppress only those (`*` matches a prefix), and give the reason after `--`:

```go
return md5.Sum(body) //pqshift:ignore PQ-WEAK-HASH -- HTTP cache key, not a security boundary

//pqshift:ignore PQ-IMPACT-* -- fixed 32-byte X25519 share, replaced in v3 of the protocol
copy(hdr[4:36], share)
```

Directives work in `.go` files and in go.mod. Suppressed findings are not dropped silently. Text output
counts them, JSON lists them under `suppressed` with the reason, and SARIF keeps them with an `inSource`
suppression that carries the reason. An impact can be suppressed at its sink or at its source.

## CI and code scanning

`-format sarif` writes SARIF 2.1.0 for `scan` and `impact`. Each result has a stable fingerprint that
does not depend on line numbers, so code scanning tracks alerts across edits. Impacts carry their
source-to-sink path as a code flow.

The repository is also a GitHub Action:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-go@v5
    with:
      go-version: stable
  - uses: Rayenbabdallah/crypto@v0.1.0
    with:
      fail-on: high        # optional: fail the job on high findings
```

It builds pqshift from the action's own source, so the ref you pin is the version you run. It then runs
`scan` and `impact` and uploads both SARIF files (categories `pqshift-scan` and `pqshift-impact`).
Inputs: `working-directory`, `packages`, `impact`, `upload`, `fail-on`.
For a ratchet instead of a threshold, run `pqshift verify -baseline` with a scan saved from the default
branch.

## Usage

```

pqshift scan [flags] [packages]        # packages default to ./...
  -C dir             run in dir (module root or below)
  -format fmt        text (default), json, sarif, cbom
  -o file            write to file
  -min-severity s    info|low|medium|high (default: low for text, info otherwise)
  -fail-on s         exit 1 if any finding is at or above s (for CI)
  -tests             include _test.go files

pqshift impact [flags] [packages]
  -C dir             run in dir (module root or below)
  -format fmt        text (default), json, sarif
  -o file            write to file
  -sig target        ml-dsa-44, ml-dsa-65 (default), ml-dsa-87, slh-dsa-128s, slh-dsa-128f
  -kem target        ml-kem-768 (default), ml-kem-1024, x25519mlkem768
  -fail              exit 1 if any impact is found (for CI)
  -tests             include _test.go files

pqshift plan [flags] [packages]
  -C dir             run in dir (module root or below)
  -format fmt        text (default), markdown, json
  -o file            write to file
  -sig, -kem         replacement targets, as for impact
  -date YYYY-MM-DD   count deadlines from this date (default: today)
  -tests             include _test.go files

pqshift fix [flags] [packages]
  -C dir             run in dir (module root or below)
  -w                 write the rewrites (default: print a diff)
  -include classes   also apply compat, protocol, or all
  -tests             include _test.go files

pqshift verify [flags] [packages]
  -C dir             run in dir (module root or below)
  -format fmt        text (default), json
  -o file            write to file
  -baseline file     a 'pqshift scan -format json' file from before the change
  -probe host:port   TLS endpoint that must negotiate a hybrid group (repeatable; port defaults to 443)
  -test=false        skip go test
  -timeout d         time limit for each go command (default 10m)
  -sig, -kem         replacement targets for the impact check
  -tests             include _test.go files in the analyses
```

The defaults follow NIST IR 8547: ML-KEM-768 is NIST's recommended KEM, and ML-DSA-65 is the signature at
the same security category.

Flags go before package patterns. The target module has to load (`go list` must work), because pqshift
type-checks the code.

## Evaluation

pqshift was run on 16 open-source Go projects, including caddy, coredns, boulder, lego, smallstep,
nats-server, syncthing, age and pion/dtls (1252 packages). Each command takes 0.4–4.3 s per project with
a warm build cache. `impact` reports 6 size assumptions, all real. Four are in pion/dtls, whose DTLS 1.2
ECDHE key exchange puts the key share behind a one-byte length, too small for an ML-KEM-768 share.
Triage of the first pass led to fixes for one class of false impacts, three severity errors and a missed
library (DNSSEC via miekg/dns). [docs/evaluation.md](docs/evaluation.md) has the per-project results, what
was checked by hand, and the limits: recall is not measured, and effort points are not calibrated against
real migrations.

## Development

```
go test ./...
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a rule. Security reports: [SECURITY.md](SECURITY.md).

`testdata/fixture`, `testdata/libs`, `testdata/oldgo`, `testdata/oldlib` and `testdata/impact` are small modules
(`testdata/fixmod`, `testdata/fixgodebug` and `testdata/fixbroken` hold the edge cases for `fix`). Every expected finding is
marked inline:

```go
priv, err := ecdh.P256().GenerateKey(rand.Reader) // want PQ-ECDH-KEYGEN
```

```go
return [64]byte(sig) // sink PQ-IMPACT-ARRAY
```

The tests fail on any missing **or unexpected** finding. `testdata/fixture/clean` and
`testdata/impact/safe` must stay silent. `plan` tests pin the items each fixture produces.
