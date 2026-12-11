# Reproducible contract upgrade compatibility demo

This is a controlled local demo, not a deployment, production test, external
adoption claim, or proof that an upgrade is safe. It shows how SorobInspect
compares a baseline and candidate, explains decoded interface and structural
Wasm changes, and applies `--fail-on-breaking` consistently.

## Run

Prerequisites: Python >= 3.8 (the script checks the interpreter version and
fails with a clear error otherwise; CI pins Python 3.12) and the Rust
toolchain declared by this repository (MSRV 1.87).
The default command builds SorobInspect, runs four offline scenarios, then
downloads the Reflector release pair from `tests/corpus/public-contracts.json`
to a temporary directory and rejects size/hash mismatches:

```bash
python3 scripts/run_upgrade_demo.py
```

For only the offline controlled scenarios:

```bash
python3 scripts/run_upgrade_demo.py --local-only
```

Exit codes are distinct by failure kind. If the public download itself
fails (network/URL error), the local results are still printed, Reflector is
reported `NOT TESTED`, and the script exits 2. If downloaded bytes do not
match the manifest size or SHA-256, that is a validation failure, not a
network failure: the script refuses the unverified bytes and exits 3. Public binaries are never
copied into the repository. Output contains no dates or temporary paths and
is deterministic for the same inputs.

## Controlled artifacts

Source is in `source/`; binaries are in `artifacts/`. They were built on
2026-12-11 with soroban-sdk exactly 30.0.0, official stellar-cli 30.0.1
(`f2a7b74175c34585f3b30a1abf42a2d41cbcc390`), rustc 1.100.0, target
`wasm32v1-none`, and env-meta 30/0. Metadata records
`rssdkver=30.0.0#414dd7dd95e6798db7d23899f94187017e41077d` and
`cliver=30.0.1#f2a7b74175c34585f3b30a1abf42a2d41cbcc390`.

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| `baseline.wasm` | 1176 | `e15885a229ac2ef62b0adba4b8725c41788bd1c712ee91b28593218920541771` |
| `additive.wasm` | 1762 | `3a4abc034aa5cbdd398f768675c0849472f76abfd6011fe2a7691f7d448ac8eb` |
| `breaking.wasm` | 1154 | `1cd2ef3bbe4f671b5d93f99e465e130589b866791e0be15a7c7f257f7502a602` |

Rebuild procedure (repeat the copy/build step for each source file):

```bash
stellar contract init upgrade-demo --name upgrade-demo
sed -i 's/soroban-sdk = "29"/soroban-sdk = "=30.0.0"/' upgrade-demo/Cargo.toml
cp examples/upgrade-compatibility/source/baseline.rs \
  upgrade-demo/contracts/upgrade-demo/src/lib.rs
rm -f upgrade-demo/contracts/upgrade-demo/src/test.rs
(cd upgrade-demo && stellar contract build)
```

The demo project's transitive Cargo.lock is not committed. Exact SDK, CLI,
and rustc versions and artifact hashes are recorded, but future transitive
dependency resolution may change rebuilt bytes. The committed artifacts make
the demo itself deterministic.

The unknown candidate is not SDK-built: the script deterministically removes
the single `contractspecv0` custom section from the baseline in a temporary
directory. Its observed SHA-256 is
`913b4ff5b32c4956ffb942ede74dbd56c9517cf8c0a836e7c89d12fa1fff7c69`.

## Expected scenarios

| Scenario | Evidence | Verdict | Gate exit |
|---|---|---|---:|
| Identical | Baseline compared with itself; no changes | `identical` | 0 |
| Additive | Adds `describe`, `Extra`, `Described`, and one function export | `non_breaking` | 0 |
| Breaking | `quote.amount` changes `I128 -> U64`; imports also change | `breaking` | 1 |
| Unknown | `contractspecv0` removed; exports remain identical but interface evidence is insufficient | `unknown` | 1 |
| Reflector Pulse v6.0.1 → v7.1.0 | Public release artifacts P27/0 → P28/0; `UpdateEvent` removed; imports change; structured exports identical | `breaking` | 1 |

Reflector hashes are verified against the public-contract corpus manifest:
`8ecd1857496df2c15aaab4d18d2d7689542a62814245e9b2c613c609b86bd11c` and
`25fc306065cbb9b05461db78ec259802cb916053ba5b3ab911b0a72dd1a81439`.
They are GitHub release artifacts, not automatically deployed binaries. Event
removal is interface-breaking evidence under SorobInspect's rules; it does not
prove that the project's upgrade automatically failed or was unsafe in context.

## Reading the result

- `identical`: decoded spec and reported structural comparison found no change.
- `non_breaking`: only additions or other changes classified non-breaking by
  the documented structural rules. This is not a semantic safety guarantee.
- `breaking`: at least one decoded interface change can break existing callers
  or consumers. Inspect the named function, type, or event change.
- `unknown`: evidence is insufficient, such as a missing/undecodable spec. The
  CI gate fails closed rather than guessing.
- Protocol metadata and its operator-supplied assessment are separate from the
  spec verdict. `accepted_to_accepted` here only applies the env-meta version
  rule to target protocol 30; it is not live host acceptance.

## Limitations

SorobInspect is not a full ABI, storage-layout, semantic-equivalence,
authorization, TTL, host-import registry, runtime, or host-acceptance verifier.
Diff output keeps `abi_compatibility: not-assessed`; validation reports
`export_signature_abi` and `export_kind_other_than_function` as `not_checked`
when a spec is available. Host imports are structural names, not validated
signatures or minimum-protocol entries. A compatible interface can still have
incompatible storage, behavior, permissions, or deployment requirements.
