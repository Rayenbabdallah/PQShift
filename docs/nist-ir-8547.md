# NIST IR 8547 (final): notes for pqshift

Source: NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*, final, published 2026-10-27
(draft was 2024-11-12). https://doi.org/10.6028/NIST.IR.8547 · https://csrc.nist.gov/pubs/ir/8547/final

These notes summarize the parts that drive pqshift's rule table. Paraphrased; check the report for exact wording.

## Timeline for quantum-vulnerable public-key crypto

All are **deprecated after 2030, disallowed after 2035**. This applies at every security strength;
the 2024 draft keyed parts of it on 112-bit strength.

| Family | Standard | Parameters | Table |
|---|---|---|---|
| ECDSA | FIPS 186 | ≥112-bit | 2 |
| EdDSA | FIPS 186 | ≥128-bit | 2 |
| RSA signatures | FIPS 186 | ≥112-bit | 2 |
| Finite-field DH, MQV | SP 800-56A | ≥112-bit | 4 |
| Elliptic-curve DH, MQV | SP 800-56A | ≥112-bit | 4 |
| RSA key establishment | SP 800-56B | ≥112-bit | 4 |

Federal overlay (EO 14412, OMB M-26-15): high-value assets, high-impact systems, and systems whose data is
still mission-sensitive in 2030 must use PQC for **key establishment by 2030-12-31** and for **signatures by
2031-12-31**. NSM-10 keeps 2035 as the overall target. Agencies must **support TLS 1.3 by 2030-01-02**.

## Replacements

- **ML-KEM** (FIPS 203): 512 / 768 / 1024 → categories 1 / 3 / 5. **ML-KEM-768 is NIST's recommended
  default.** HQC selected as an alternate KEM (FIPS pending).
- **ML-DSA** (FIPS 204): 44 / 65 / 87 → categories 2 / 3 / 5.
- **SLH-DSA** (FIPS 205): 128 / 192 / 256 (s/f) → categories 1 / 3 / 5.
- **LMS/HSS, XMSS/XMSS^MT** (SP 800-208): stateful; mainly for firmware and code signing.
- FN-DSA (Falcon) FIPS under development.

## Hybrids

- Allowed. Key establishment uses the SP 800-56C composite `Z' = Z || T` (either order, to be updated).
  It is FIPS 140-validatable if at least one input comes from an approved scheme, so X25519+ML-KEM-768 qualifies.
- Dual/composite signatures are accommodated if at least one component is approved.
- NIST treats hybrids as temporary measures, ahead of a second move to PQC-only.

## Symmetric crypto

- Symmetric primitives giving ≥128-bit classical security are considered at least Category 1.
  **AES-128 is fine**; there is no Grover-driven need to move off it.
- 112-bit symmetric standards are **disallowed in 2030** (SHA-224, SHA-512/224, SHA3-224 collision strength).
  SHA-1 is deprecated and disallowed in FIPS-validated modules after 2030.

## Prioritization signals the report gives

- Harvest-now-decrypt-later makes **key establishment the first priority**, especially interactive
  protocols: TLS, IKE. TLS is called out as an early priority.
- Mosca's theorem (X + Y > Z) is cited explicitly.
- Signatures are not exposed to HNDL, but they are still urgent because of long transitions. **Code signing
  for devices that cannot update their verifier** needs PQ signatures now.
- Authentication can stay classical until a CRQC exists, then it must switch immediately.
- Bigger keys and signatures may need protocol changes. Systems that cannot support PQC should be inventoried
  and prioritized for replacement.
- Organizations should start with **cryptographic inventories**, migration planning and early deployments.

## How pqshift maps this

- Every quantum-vulnerable finding carries `deprecatedAfter: 2030`, `disallowedAfter: 2035` and the table reference.
- Key establishment and RSA key transport → **high**. Signatures → **medium**.
- TLS configs that cap at ≤1.2 or exclude hybrid groups → **high** (HNDL plus the TLS 1.3 mandate).
- Weak classical primitives (MD5, SHA-1, 112-bit hashes, DES/3DES, RC4) → **medium**, `classical-weak`.
- AES-128, SHA-256 and the like are **not flagged**.
