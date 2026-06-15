# cb-mpc security review — summary report

Date: 2026-06-15
Target: `coinbase/cb-mpc` @ `e97eec7` (current upstream HEAD)
Scope followed: the bug-bounty in-scope surface — public APIs under
`include/cbmpc/api/` and the protocol/crypto code they reach. Out-of-scope
(`demo-*`, `include/cbmpc/c_api/`) excluded from findings.
Method: line-by-line static review of the protocol, ZK, PVE, serialization, and
crypto-primitive code, **plus** building the library and executing
AddressSanitizer PoCs to confirm or refute each candidate. No live system was
attacked; all work is local static analysis + local PoC execution.

## Bottom line

One **Low**-severity true positive (VULN-1: honest-party DoS via uncaught
exception in access-structure DKG). **No Critical/High** (no key compromise,
forgery, share leak, or RCE) was found. The library has been through multiple
dedicated hardening passes (#84, #88, #103, #107, #109, #114, #117) and the
high-value attack surfaces are well defended. I am reporting this honestly rather
than inflating severity: the most promising memory-safety lead turned out to be a
false positive once compiled and run under ASan (documented below).

## Findings

| # | Title | Severity | Status |
|---|-------|----------|--------|
| VULN-1 | Uncaught `std::out_of_range` in access-structure DKG (`ec_dkg.cpp:394/410/423`), reachable from `dkg_ac` of ecdsa/eddsa/schnorr/tdh2 | Low (crash/DoS) | Confirmed (PoC: throw + SIGABRT) |

See `VULN-1-acdkg-uncaught-exception-dos.md`.

## Candidate investigated and DISPROVED (false positive) — recorded for transparency

**Batch-PVE `decrypt_batch`: claimed out-of-bounds read of `Q`.**
A first-pass review flagged that `ec_pve_batch_t` stores batch size `n` and the
point vector `Q` separately, and that on deserialization `Q.size()` can be made
to differ from `n` (the `convert()` guard `if (Q.size()!=n)` runs *before* the
vector deserializer overwrites `Q`), while `decrypt()` (reached with
`skip_verify=true` from the public `decrypt_batch`) loops `for i in [0,n)` reading
`Q[i]` at `pve_batch.cpp:183` with no re-check.

I built two ASan PoCs that craft such a blob through the production RSA-OAEP base
PKE and call the **public** `decrypt_batch` (`poc/poc_pve_batch_oob.cpp`). **ASan
did not report any overflow.** Root cause of the non-exploitability:

- The constructor `ec_pve_batch_t(n)` does `Q.resize(n)`, so the backing
  allocation has **capacity n**. Deserialization (`clear()` + `resize(count)` with
  `count ≤ n`) only shrinks the *size*; capacity stays `n`. The decrypt loop reads
  indices `[0,n)`, which are **always within the allocation** — no heap overflow.
- `ecc_point_t()` default-initializes `curve=nullptr, ptr=nullptr`. The
  out-of-*size* (but in-capacity) slots are null points, so `operator==` returns
  cleanly (`if(!ptr) ...`) and the binding check yields a benign `E_CRYPTO`. No
  pointer dereference, no crash, no information leak.

Net: a latent "reads stale/default elements" robustness wrinkle, but **not** a
memory-safety vulnerability and not attacker-useful (decrypt simply returns
`E_CRYPTO`). Not reported as a vuln. (This is exactly why each candidate was
compiled and run rather than reported from static reasoning alone.)

## Areas reviewed and found sound (no findings)

- **Wire deserialization (`converter_t`)** — container counts capped
  (`MAX_CONTAINER_ELEMENTS = 2^20`), length prefixes capped
  (`MAX_CONVERT_LEN = 64 MiB`, enforced on every `convert_len` branch),
  overflow-checked `at_least`/`forward`, strict trailing-byte rejection in
  `deser`. No OOB/overflow in the parser.
- **EC point parsing** — every deserialized point runs `ecurve_t::check()`
  (curve membership + subgroup test + infinity rejection). Ed25519 (cofactor 8)
  implements a genuine `q·P == O` subgroup check, not just on-curve, so
  small-subgroup points are rejected.
- **ZK proofs** (`zk_ec`, `zk_paillier`, `zk_pedersen`, `zk_elgamal_com`,
  `zk_unknown_order`, `fischlin`) — Fiat–Shamir transcripts bind all public
  inputs (verifier hash inputs are byte-identical to prover's; transcript encoder
  length-prefixes every element); scalars range-checked to `[0,q)`; Paillier
  proofs fail closed when precondition flags are still `unverified`. Two
  non-exploitable hardening notes only (unbounded Fischlin challenge `e[i]` in
  `uc_*::verify`, and `fischlin_params_t` not hashed) — neither yields a forgery.
- **Signing protocols** (`ecdsa_2p/mp`, `schnorr_2p/mp`, `eddsa`) — peer points
  validated at deserialization; batch sizes re-checked after receipt; message
  agreement bound by commitments/hashes; every signing path ends in a full
  standard signature verification against `Q`; all `verify/open/prove` returns are
  guarded with `if (rv = ...) return rv;` (no swallowed aborts).
- **Paillier validation ordering** — the no-small-factors / well-formedness proof
  (`valid.verify`) runs in DKG `step4_p2_output` **before** the key is usable for
  signing; failure aborts DKG (no key produced). The primitive layer's "trust N"
  is a documented boundary gated by that proof.
- **DRBG / RO / secret-sharing / lagrange** — sampling biases bounded by
  statistical slack or documented; reconstruction pids forced unique by
  `validate_tree` (no attacker-reachable duplicate-x division); the constant-time
  int-pid `lagrange_basis` that ignores the inverse return is dead code (no
  callers in `src/`).
- **OAEP / ML-KEM** — attacker-controlled ciphertext lengths handled by OpenSSL
  with proper length out-params; no manual length parsing.

## PoC artifacts

- `poc/poc_acdkg_throw.cpp` — VULN-1: observes the `std::out_of_range` on the real
  deserialized `party_map_t<ecc_point_t>` at the `ec_dkg.cpp:394` operation.
- `poc/poc_pve_batch_oob.cpp` — the disproved PVE candidate; included so the
  negative result is reproducible (ASan reports no overflow).

Build: custom OpenSSL via `scripts/openssl/build-static-openssl-linux.sh`, then an
ASan debug CMake build (`-DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_FLAGS=-fsanitize=address`)
producing `lib/Debug/libcbmpc.a`; link PoCs with `-fsanitize=address`.

## Responsible-disclosure note

cb-mpc is in scope for Coinbase's bug bounty; per program policy, MPC findings
should be submitted via Cantina
(https://cantina.xyz/bounties/55316f42-3c5e-4746-9bd0-0f18dcbc344b) or per
`SECURITY.md`, with a PoC that triggers through the supported public APIs. VULN-1
triggers through `coinbase::api::*::dkg_ac` (public C++ API); its end-to-end
multi-party reproduction (one malicious participant) should be staged with
independent parties per program guidance before submission.
