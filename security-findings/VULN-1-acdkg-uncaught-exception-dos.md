# VULN-1 — Uncaught `std::out_of_range` in access-structure DKG (honest-party DoS)

**Component:** `coinbase::mpc` threshold DKG (shared `ec_dkg` core)
**Reachable from public C++ APIs:** `coinbase::api::ecdsa_mp::dkg_ac`, `eddsa_mp::dkg_ac`, `schnorr_mp::dkg_ac`, `tdh2::dkg_ac`
**Class:** CWE-248 (Uncaught Exception) / CWE-703 → Denial of Service (availability)
**Severity (Coinbase cb-mpc matrix):** **Low** — "crashes" in a high-level protocol. No key/share disclosure, no forgery.
**Status:** Confirmed empirically (built against the library, exception + process termination reproduced).

---

## Description

The access-structure distributed key generation routine
`key_share_mp_t::dkg_or_refresh_ac` (`src/cbmpc/protocol/ec_dkg.cpp`, function
declared at line 264) processes, for every other quorum member `j`, the public
share map that `j` broadcast: `ac_pub_all._j`, of type
`crypto::ss::party_map_t<ecc_point_t>` = `std::map<std::string, ecc_point_t>`.

In the **fresh DKG** path (`is_refresh == false`) the honest party indexes that
attacker-controlled map by the access-structure root node name using
`std::map::at`:

```cpp
// src/cbmpc/protocol/ec_dkg.cpp:394
ecc_point_t Qj = ac_pub_all._j.at(ac.root->name);
```

Everything executed for party `j` *before* this line consumes only the **values**
of the map (it iterates the map to build `Rs`, opens the commitment over `Rs`,
and ZK-verifies `Rs`); none of it requires `ac.root->name` to be a key:

```cpp
// src/cbmpc/protocol/ec_dkg.cpp:382-394
std::vector<ecc_point_t> Rs;
for (const auto& [node_name, internal_pub_shares] : ac_pub_all._j) {  // values only
  Rs.push_back(internal_pub_shares);
}
com_R_tag.set(rho_all._j, c_all._j);
if (rv = com_R_tag.open(Rs, pi_r_all._j)) return ...;     // checks values, not keys
cs[j] = c_all._j;
if (rv = pi_r_all._j.verify(Rs, sid, j)) return ...;      // checks values, not keys
if (is_refresh) {
  ac_pub_all._j[ac.root->name] = curve.infinity();        // only the REFRESH path inserts the key
}
ecc_point_t Qj = ac_pub_all._j.at(ac.root->name);         // <-- throws if key absent (fresh DKG)
```

A malicious quorum member can therefore broadcast a perfectly well-formed map
that simply **omits the `root` key** (and commit/prove consistently over the
values it did include). `std::map::at` then throws `std::out_of_range`.

The in-scope public C++ API layer (`src/cbmpc/api/*.cpp`, headers
`include/cbmpc/api/*.h`) contains **no** `try/catch` (verified: `grep -r catch
src/cbmpc/api` returns nothing). Only the out-of-scope C wrapper
(`src/cbmpc/c_api/*`) wraps calls in `catch(...)` — which is itself evidence that
the maintainers know protocol code can throw and expect the boundary to convert
exceptions to `error_t`. Through the supported C++ API the exception escapes the
documented `error_t` contract and terminates the honest party's process.

The same pattern (same attacker map, same function) recurs at lines **410** and
**423** (`ac_pub_all._j.at(job.get_name(l))`), so omitting any expected node name
reaches an equivalent throw.

## Vulnerable code

`src/cbmpc/protocol/ec_dkg.cpp:394` (and `:410`, `:423`), inside
`key_share_mp_t::dkg_or_refresh_ac` (declared at `:264`):

```cpp
ecc_point_t Qj = ac_pub_all._j.at(ac.root->name);                 // 394
...
Q += ac_pub_all._j.at(ac.root->name);                             // 410 (loop over quorum)
...
Qis[job.get_name(l)] += ac_pub_all._j.at(job.get_name(l));        // 423 (nested loop)
```

`ac_pub_all` is broadcast input (`job.plain_broadcast(h_all, ac_pub_all, ...)`,
`:368`). Its element type is deserialized by the generic
`converter_t::convert(std::map<...>&)`, which reads a wire-supplied key/value list
and performs **no** validation that the keys equal the expected access-structure
node names.

## Proof of concept

The PoC drives the exact defective operation on the **real type** and the **real
deserializer**. The attacker serializes a `party_map_t<ecc_point_t>` lacking the
`root` key; the honest side deserializes it (succeeds, no key validation) and
performs the `ec_dkg.cpp:394` indexing.

Files: `poc/poc_acdkg_throw.cpp` (observes the throw) and the uncaught variant
below (shows process termination).

Observed output of the uncaught variant (compiled against the library):

```
[*] reproducing ec_dkg.cpp:394 with NO try/catch (as in the public C++ API)
terminate called after throwing an instance of 'std::out_of_range'
  what():  map::at
Aborted
=== process exit code: 134 (134 = SIGABRT/terminate) ===
```

And the instrumented PoC:

```
[*] attacker broadcast map keys = {leaf_A, leaf_B}; serialized 87 bytes
[*] honest deser rv=0, received 2 entries, contains 'root'=0
[*] executing ec_dkg.cpp:394 ->  ac_pub_all._j.at("root")
[+] CONFIRMED: std::out_of_range thrown: "map::at"
```

This confirms: (1) the real converter accepts the key-omitting map (`rv=0`), and
(2) the `.at(root)` call throws.

## Proof that no mitigation stops the attack

- **No key validation on the reached path.** Between deserialization and line
  394 the code only consumes the map's values (`Rs`); `com_R_tag.open` and
  `pi_r_all.verify` validate those values cryptographically but never assert the
  presence of `ac.root->name` (or any specific key). Confirmed by reading
  `:382–394`.
- **The commitment/ZK proof do not constrain keys.** A malicious `j` controls its
  own commitment `c_all._j`, randomness `rho_all._j`, ZK proof `pi_r_all._j`, and
  the map. It can commit/prove consistently over whatever value set it chooses,
  so `open` and `verify` succeed for a key-omitting map.
- **The key is only inserted in the refresh branch.** Line 391–393 inserts
  `root` only when `is_refresh` is true; the fresh `dkg_ac` path does not, so the
  guard does not cover this case.
- **No exception barrier in the in-scope API.** `grep -rn catch src/cbmpc/api`
  → no matches; the C++ public API does not convert the throw to `error_t`. The
  uncaught-variant PoC demonstrates `std::terminate`/SIGABRT.

## Attacker requirements

- Be an authorized participant in an **access-structure** DKG quorum
  (`dkg_ac`) for ECDSA-MP, EdDSA-MP, Schnorr-MP, or TDH2. (MPC trust model:
  parties are mutually distrusting; a malicious participant is exactly the
  adversary these protocols defend against.)
- Ability to send the round-`h_all, ac_pub_all, ...` broadcast with a map of the
  attacker's choosing (i.e., normal protocol participation).
- No special privileges, no network MITM, no secrets.

## Steps to reproduce

1. Build the library (custom OpenSSL 3.6.1 per `scripts/openssl/build-static-openssl-linux.sh`), e.g. an ASan debug build producing `lib/Debug/libcbmpc.a`.
2. Compile the PoC:
   ```
   export OSSL=/usr/local/opt/openssl@3.6.1
   g++ -std=c++17 -g -fsanitize=address -I include -I include-internal -I $OSSL/include \
       poc/poc_acdkg_throw.cpp lib/Debug/libcbmpc.a $OSSL/lib64/libcrypto.a -lpthread -ldl \
       -o poc/poc_acdkg_throw
   ```
3. Run `./poc/poc_acdkg_throw` → prints "CONFIRMED: std::out_of_range thrown".
4. For the end-to-end effect: in a real `coinbase::api::ecdsa_mp::dkg_ac` run with
   ≥2 quorum members where one is malicious, have the malicious member broadcast
   `ac_pub_all` omitting the access-structure root node entry. Each honest party
   reaches `ec_dkg.cpp:394`, throws `std::out_of_range`, and—absent an
   application-level `catch(...)` around the C++ API—terminates (SIGABRT, exit
   134), as shown by the uncaught-variant PoC.

## Impact

A single malicious quorum participant can deterministically **crash every honest
party** during access-structure key generation (and the analogous step for
EdDSA/Schnorr/TDH2), aborting the ceremony. This is a denial-of-service /
availability issue: it prevents key generation and can be repeated to keep the
ceremony from ever completing. It does **not** disclose key material, leak
shares, or forge signatures. Per the Coinbase cb-mpc severity matrix this is a
**Low** ("crashes") issue. Recommended fix: replace the `.at(...)` calls with
`find(...)` + explicit `E_CRYPTO`/`E_FORMAT` abort (matching the existing pattern
in `verify_share_against_ancestors_pub_data`), or validate that each received
`ac_pub_all._j` contains exactly the expected node-name key set before use.
