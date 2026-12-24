# Schnorr Forge

**Schnorr Signatures · BIP-340 · secp256k1**

An interactive, browser-only lab for BIP-340 Schnorr signatures. Generate a key, sign a message, and verify it with real elliptic-curve arithmetic — then step through the signing equation, reuse a nonce to watch the private key fall out by algebra, and see how two signatures add into one.

> **Not production cryptography — a teaching demo.** Keys are generated per-session in memory and never stored or transmitted. There is no backend. For real signing, use the [`@noble/curves`](https://github.com/paulmillr/noble-curves) `schnorr` implementation — which this demo cross-checks against byte-for-byte. Check its version against its audit record before you rely on it: its latest independent audit is "at version 2.3.0, in Aug 2026, by [Trail of Bits]", and this lab pins `^2.4.0`.

## What It Is

Schnorr is the signature ECDSA wishes it were: one clean, **linear** equation.

```
sign:    s = k + e·x            e = tagged-hash(R.x ‖ P.x ‖ m)
verify:  s·G = R + e·P          R = k·G,  P = x·G
```

- **x** private key · **P = x·G** public key (x-only, 32 bytes in BIP-340)
- **k** one-time secret nonce · **R = k·G** the public commitment
- **e** the Fiat–Shamir challenge · **s** the response

The primitives are **BIP-340 Schnorr over secp256k1** (x-only public keys, tagged hashes, 64-byte signatures) with BIP-340 deterministic nonce derivation. Group arithmetic comes from `@noble/curves`; **the BIP-340 layer itself — tagged hashes, the commit/challenge/respond equation, x-only/even-y encoding, and verification — is hand-rolled** in [`src/schnorr/bip340.ts`](src/schnorr/bip340.ts) so every intermediate value is inspectable. The **security model** is standard EUF-CMA signatures: unforgeable without the private key, provided the nonce is never reused.

That last clause is the whole drama of this lab. Schnorr's linearity is exactly what makes multisig and threshold signing possible — and exactly what turns one reused nonce into total key compromise.

In the **Challenge**, students write that key recovery themselves in Python and measure how often it works: first against the deliberately broken signer that reuses a nonce, then against BIP-340's own nonce derivation, where the same program fails.

## Exhibits

1. **Sign & Verify** — Pick or randomize a key, supply a message as **UTF-8 text or exact hex bytes**, choose deterministic or randomized (hedged) nonce derivation, and sign. See the three moves (commit `R`, challenge `e`, respond `s`), the 64-byte signature, and a **compute-both-sides** verification that shows `s·G` and `R + e·P` byte-for-byte. A "Break it" button flips one message byte and watches the real verifier reject it, an optional **BIP-340 details** disclosure exposes the even-y/parity normalization on real intermediates, and copy/export/shareable-verify-link actions handle only public artifacts (private key copy is separately marked).
2. **Verify Workbench** — Paste an x-only public key, signature, and message (UTF-8 or hex) from **any** BIP-340 implementation — no private key needed — and watch the explicit five-stage pipeline decide: parse & lengths → range checks → lift points → recompute challenge → compare `s·G` against `R + e·P`. Curated presets cover a valid signature and the malformed rejections (off-curve key, out-of-range scalar, changed message, wrong length).
3. **The Equation** — A user-driven, step-at-a-time walk through commit → challenge → respond → verify, ending in the algebra `s·G = (k + e·x)·G = R + e·P`. Motion is tied to your clicks; nothing loops on its own.
4. **Nonce Reuse → Key Recovery** — The break-it centerpiece. A deliberately faulty signer reuses one nonce across two messages; the panel then runs the actual recovery `x = (s₁ − s₂)·(e₁ − e₂)⁻¹ mod n` and shows the recovered key **equals** the real secret. Isolated and clearly marked broken — never the default path.
5. **BIP-340 Test Vectors** — All 19 official vectors run through the same hand-rolled `verify()`, including the malformed cases that must be **rejected** (point off the curve, out-of-range scalars, negated values). Each row expands to its full artifacts and the exact failing stage, and can be sent to the Verify Workbench. Green means our verdict matched the spec.
6. **Why Linearity Matters** — Two independent signers produce responses `s₁`, `s₂` that literally add into one combined signature the ordinary verifier accepts against the summed key — the seed of Schnorr multisig, pointing to MuSig2 and FROST.
7. **Challenge** — The last tab. Students write the nonce-reuse recovery in Python, run it in the page against fresh games, and then run the same program against BIP-340's own nonces. See [Challenge: Recover the Key in Python](#challenge-recover-the-key-in-python).

Several exhibits end with an optional **quick check** — a one-question prediction with an immediate explanation — targeting a common misconception. The lab stays fully usable whether or not you answer them.

## When to Use It

- **Use** Schnorr/BIP-340 when you want short, linear, aggregatable signatures — Bitcoin Taproot, multisig, threshold signing.
- **Use** deterministic (or hedged) nonce derivation **always** — never a bare RNG for the nonce.
- **Do NOT** roll your own signer for production from this code. It is optimized for transparency, not constant-time safety. Use `@noble/curves`, `libsecp256k1`, or an equivalent audited library.
- **Do NOT** ever reuse a nonce, derive it from anything an attacker can force to repeat, or truncate its entropy. Exhibit 4 shows exactly why.

## Live Demo

**https://systemslibrarian.github.io/crypto-lab-schnorr-forge/**

Sign a message, flip a byte and watch verification fail, force a nonce reuse and recover a key, and combine two signers into one signature — all in the browser, no install.

## Challenge: Recover the Key in Python

The [Challenge tab](https://systemslibrarian.github.io/crypto-lab-schnorr-forge/#challenge) lets
students write and run Python in the page. It is at intermediate level and has two exercises.

| Exercise | Who signs the two messages | What the program must return |
| --- | --- | --- |
| Reused nonce | the deliberately broken signer from Exhibit 4, with one nonce for both messages | the private key `x` as exactly 32 bytes, most significant byte first |
| BIP-340 nonces | the lab's real BIP-340 signer, with `aux_rand` set to 32 zero bytes | the same; the program from the first exercise should fail here |

Every game makes a new private key (and, for the broken signer, a new nonce) and signs the
messages "Pay Alice 10 coins" and "Pay Mallory 10000 coins". The program calls `oracle.info()`,
which is free and allowed up to 8 times per game, and receives the x-only public key, both messages
and both 64-byte signatures. It needs only SHA-256 and whole numbers, no curve arithmetic.

A game is won only when both of these are true:

1. The 32 bytes are a number `x` from 1 to n − 1, so they can be a private key at all.
2. `x·G` gives the public key of the game, checked with the lab's own point arithmetic. A BIP-340
   public key is only the x coordinate of that point, so `x` and `n − x` both count
   ([BIP 340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki), Public Key Generation).

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval.
Predicted from the algebra, not from running the code: the worked solution subtracts the two
signatures, `s₁ − s₂ = (e₁ − e₂)·x`, divides, and wins every game against the broken signer. The
starter returns 32 zero bytes and wins none. A control that uses one signature only, `x = s₁·e₁⁻¹`,
wins none, because the nonce stays in its result. Against BIP-340's own nonces the same solution
wins none: the two signatures carry different `R` values, so subtracting them does not cancel the
nonce. An exception, a wrong return type or a timeout stops the run as an error and is never
counted as a win. The result is about this lab's two signers, not about any real wallet.

The signers and the point arithmetic are the ones the exhibits use, in `src/schnorr/`. The rules of
the game are in `src/challenge/schnorr-recovery.ts`. The panel loads in its own chunk the first time
its tab opens, and Python runs in the browser with Pyodide, which is served from this site and
loaded only on the first run.

**Python kit.** The panel links to `schnorr-forge-python-kit.zip`, which plays the same games on
your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- **Nonce reuse** — two signatures under one key with the same `k` leak the private key by subtraction (Exhibit 4). The same root cause sank the Sony PlayStation 3 signing key (2010) and has drained Bitcoin wallets — those were ECDSA, where the recovery algebra differs in detail, but the fatal ingredient is identical: one `k` used twice.
- **Predictable / low-entropy nonces** — a nonce an attacker can guess or bias is as fatal as reuse; BIP-340 derives it deterministically from the message and key for this reason.
- **Malleability / malformed inputs** — BIP-340 fixes strict encodings; the verifier rejects non-canonical `R`/`s`, off-curve points, and out-of-range scalars (Exhibit 5).
- **Naive key aggregation** — simply adding public keys and nonces (Exhibit 6's teaser) is insecure against rogue-key and Wagner attacks; MuSig2 and FROST exist to fix that.

## Real-World Usage

BIP-340 Schnorr is deployed in **Bitcoin Taproot** (activated 2021) for single-key and multisig spending, and underpins **MuSig2** key aggregation and **FROST** threshold signing. The same commit-challenge-respond structure is the Schnorr identification protocol behind much of the zero-knowledge and threshold-signature literature.

## Threat Model & Scope

What "not production crypto" concretely means here:

- **Secrets are deliberately on screen.** The lab renders private keys and nonces so you can watch the arithmetic. Browser extensions, injected scripts, and devtools can read anything the page holds.
- **No timing guarantees.** JavaScript cannot promise constant-time execution and cannot reliably zeroize secrets from memory. This code is optimized for transparency, not side-channel resistance.
- **Conformance ≠ audit.** The hand-rolled BIP-340 layer is **specification-conformant and differentially tested** against `@noble/curves` (independently audited "at version 2.3.0, in Aug 2026, by [Trail of Bits]", one release behind the `^2.4.0` pinned here) and the official vectors — but it has not itself received an independent security audit.
- **Provenance.** Test vectors are the 19 official rows from [`bitcoin/bips` `bip-0340/test-vectors.csv`](https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv); the differential oracle is `@noble/curves` v2. Group arithmetic (point mul/add, field sqrt, scalar inverse) is Noble's; tagged hashes, the sign/verify equation, x-only/even-y encoding, nonce-reuse recovery, and the textbook aggregation teaser are hand-rolled. The aggregation panel is intentionally **textbook full-point Schnorr**, not BIP-340.

Bottom line: great for learning exactly what BIP-340 signs and why a signature passes or fails; never for protecting real funds.

## How to Run Locally

```bash
npm install
npm run dev          # http://localhost:5173/crypto-lab-schnorr-forge/
npm run build        # typecheck + production build to dist/
npm test             # unit tests incl. BIP-340 KATs, then the Python kit's tests
npm run test:challenge-mutations # proves the Challenge tests notice a broken rule (slow)
npm run test:maintenance # publishing and evidence-lifecycle controls
npm run size-budget  # compressed-bundle budget (build first)
npm run test:a11y    # WCAG 2.1 AA axe gate, both themes (build first)
npm run test:e2e     # functional flows on Chromium + a mobile viewport
npm run test:e2e:all # full matrix: Chromium, Firefox, WebKit, mobile, and the Python Challenge
```

## Build & Verify

- **86 unit tests** (Vitest, colocated `src/**/*.test.ts`), 8 of them for the Challenge, run in CI on every push and before every merge.
- **28 BIP-340 spec KAT assertions** — [`src/schnorr/vectors.ts`](src/schnorr/vectors.ts) holds all 19 official test vectors; [`src/schnorr/vectors.test.ts`](src/schnorr/vectors.test.ts) checks verification against every row **and** reproduces the exact expected signature for the 8 signing vectors. Our signatures are additionally cross-checked byte-for-byte against `@noble/curves` schnorr in a **differential sweep across 40 keys/messages/aux/lengths** ([`src/schnorr/bip340.test.ts`](src/schnorr/bip340.test.ts)), and every verifier rejection branch and pipeline stage is named in a test.
- **Strict parsing & boundaries** — [`src/schnorr/field.test.ts`](src/schnorr/field.test.ts) proves malformed hex fails closed (no partial parse) and exercises scalar/coordinate boundaries (`0`, `1`, `n-1`, `p`).
- **Attack correctness** — [`src/schnorr/attack.test.ts`](src/schnorr/attack.test.ts) proves nonce-reuse recovery returns the exact private key across many keys, and fails closed when nonces differ or messages coincide.
- **Python Challenge** — [`python/fixtures/schnorr-recovery.json`](python/fixtures/schnorr-recovery.json) holds values that the page and the kit must both reproduce: published BIP-340 rows 0, 15 and 16, and a nonce-reuse pair made by a standalone script written from the BIP-340 text, which first reproduced all 19 official rows. **15 tests for the Python kit** check its own separate Python signers against those values. **15 browser tests** ([`e2e/challenge.spec.ts`](e2e/challenge.spec.ts)) run real Python in the page, and the accessibility gate scans the panel after a finished run and after an error. **39 deliberate mistakes** in the rules of the Challenge are applied one at a time; each one changes the production build and makes a named test fail, and the measured hashes are in `mutation-evidence-challenge.json`.
- **Accessibility gate** — `@axe-core/playwright` scans the production build for **zero** WCAG 2.1 A/AA violations in **both** themes ([`e2e/a11y.spec.ts`](e2e/a11y.spec.ts)).
- **Functional flows** — role-based end-to-end scenarios ([`e2e/flows.spec.ts`](e2e/flows.spec.ts)) run on **Chromium, Firefox, WebKit, and a mobile viewport**: sign/verify, tamper-rejects, workbench presets, vector hand-off, aggregation, keyboard tab roving, skip navigation, no-overflow geometry, and 44px touch targets.
- **Gated CI and deployment** — one workflow ([`.github/workflows/deploy.yml`](.github/workflows/deploy.yml)) runs maintenance controls, typecheck, unit tests, build, the size budget, the a11y/claims gate, and cross-browser flows **before merge**. Pull requests receive no Pages write credentials and publish no artifact; `main` stamps the exact source revision, deploys only after the same gate, and verifies the served revision.

## Performance

All arithmetic runs in the browser in a few milliseconds per operation. There is no backend. After the initial static load, the only downloads are the Challenge's own files from this site: its panel when its tab first opens, and Python (Pyodide, about 13 MB before transfer compression) on the first Run. A CI **compressed-size budget** ([`scripts/size-budget.mjs`](scripts/size-budget.mjs)) holds the first paint to ≤ 35 kB gzip JS and ≤ 10 kB gzip CSS (currently ~31 kB / ~3 kB). The Challenge's deferred chunks have their own caps: the panel ≤ 30 kB gzip JS and ≤ 5 kB gzip CSS, Python's loader ≤ 10 kB gzip JS.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **BIP 340 signature specification.** Pieter Wuille, Jonas Nick, Tim Ruffing. Schnorr Signatures for secp256k1. BIP 340, assigned 2020-01-19. [Official BIP 340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki). The byte-level signature and verification specification used by the lab.
- **Original signature construction.** C. P. Schnorr. Efficient signature generation by smart cards. Journal of Cryptology, 1991, pp. 161-174. [doi:10.1007/BF00196725](https://doi.org/10.1007/BF00196725). The 1991 journal article in the Schnorr signature lineage; BIP 340 is a distinct later specification.
- **Nonce reuse in deployed signers.** Samson Umezulike, Fabian Bäumer, Sebastian Strasda, Sebastian Schinzel, Marcus Brinkmann, Fabian Ising. Harvesting Private Keys at Internet Scale: A Ten Billion Signature Study of Weak Nonces in Digital Signatures. arXiv preprint 2612.18307, 2026. [doi:10.48550/arXiv.2612.18307](https://doi.org/10.48550/arXiv.2612.18307). Examines over 10 billion ECDSA, Schnorr and EdDSA signatures from blockchains and network protocols and recovers 410,566 private keys from reused, shared or biased nonces, 678 of them Bitcoin Taproot keys whose wallets held 98% of the funds: the nonce failure that Exhibit 4 and the Challenge's first exercise exploit, found in deployed signers.
- **Fault attacks on deterministic and hedged nonces.** Diego F. Aranha, Claudio Orlandi, Akira Takahashi, Greg Zaverucha. Security of Hedged Fiat-Shamir Signatures under Fault Attacks. Advances in Cryptology - EUROCRYPT 2020, 2020, pp. 644-674. [doi:10.1007/978-3-030-45721-1_23](https://doi.org/10.1007/978-3-030-45721-1_23). Explains how fault attacks recover the whole signing key from signers with deterministic nonces by provoking a nonce reuse, and proves which faults a hedged nonce (secret key, message and fresh randomness hashed together, as BIP 340 does with aux_rand) stops and which it does not: the deterministic and hedged nonce options of Exhibit 1.
- **Attacks on two-round Schnorr multi-signatures.** Manu Drijvers, Kasra Edalatnejad, Bryan Ford, Eike Kiltz, Julian Loss, Gregory Neven, Igors Stepanovs. On the Security of Two-Round Multi-Signatures. IEEE Symposium on Security and Privacy (SP 2019), 2019, pp. 1084-1101. [doi:10.1109/SP.2019.00050](https://doi.org/10.1109/SP.2019.00050). Shows that the two-round Schnorr multi-signature schemes of the time, the 2018 two-round MuSig among them, cannot be proved secure with known techniques, and breaks all of them with practical sub-exponential attacks: the danger behind Exhibit 6's warning that adding keys and nonces naively is not a safe multi-signature.
- **Nonce reuse in Schnorr multi-signatures.** Jonas Nick, Tim Ruffing, Yannick Seurin, Pieter Wuille. MuSig-DN: Schnorr Multi-Signatures with Verifiably Deterministic Nonces. ACM Conference on Computer and Communications Security (CCS 2020), 2020, pp. 1717-1731. [doi:10.1145/3372297.3417236](https://doi.org/10.1145/3372297.3417236). Explains why deterministic nonces, safe for a single signer, cannot simply be used in a multi-signature, where an attacker can trick an honest signer into two partial signatures with the same nonce and learn its key, and builds a MuSig variant on secp256k1 whose signers prove their nonces with a zero-knowledge proof: the key recovery of Exhibit 4 returning in the multi-signatures of Exhibit 6.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [MuSig Gate](https://systemslibrarian.github.io/crypto-lab-musig-gate/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)
- [Blind Sign](https://systemslibrarian.github.io/crypto-lab-blind-sign/)
- [ECDSA Forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/)
- [Bitcoin Script](https://systemslibrarian.github.io/crypto-lab-bitcoin-script/)

<!-- END GENERATED RELATED DEMOS -->
