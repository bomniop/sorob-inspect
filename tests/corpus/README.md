# Public-contract corpus (manifest-first)

`public-contracts.json` pins public GitHub **release artifacts** by direct
asset URL, size, SHA-256/Wasm hash, env-meta, verified toolchain metadata,
license, provenance confidence, and expected structural counts. Binaries are
not copied into this repository. A release artifact is not automatically the
currently deployed binary, and successful offline inspection is not host
acceptance.

Observed 2026-12-11:

| Artifact | Env | Functions/types/events | Imports | Result |
|---|---:|---:|---:|---|
| Reflector Pulse v6.0.1 | P27/0 | 23/6/1 | 37 | Names match Stellar CLI 30.0.1 |
| Reflector Pulse v7.1.0 | P28/0 | 23/6/0 | 39 | Names match |
| Reflector Beam v7.1.0 | P28/0 | 23/7/0 | 48 | Names match |
| Blend Pool v2.0.0 | P22/0 | 27/19/0 | 49 | Names match; `_` unmatched |
| Soroswap Router v0.0.1 (optional) | P20/0 | 20/7/0 | 28 | Names match; `_` unmatched |

All artifacts retain `export_signature_abi` and
`export_kind_other_than_function` as `not_checked`. Host imports are reported
by their short Wasm names only; there is no host-import signature/protocol
registry. There is no P25 entry: Upshift is excluded pending BSL review.
Trustless Work is deferred. This corpus proves no public P29/P30
compatibility; Protocol 30 evidence remains the self-built fixture.

Reflector Pulse v6.0.1 to v7.1.0 is a real diff pair: spec compatibility is
`breaking` because `UpdateEvent` was removed, while structured exports are
`identical`. The legacy export lists use name + external-kind identity, so
Wasm index shifts alone are not additions/removals.

Normal tests validate the manifest offline. Networked validation is manual:

```bash
cargo build --locked
python3 scripts/validate_public_corpus.py --stellar /path/to/stellar
```

The script downloads only to a temporary directory, rejects size/hash
mismatches, runs inspect/validate/diff, and, when Stellar CLI is supplied,
compares interface names and Wasm hash. Attestation or release provenance does
not by itself prove byte-identical reproduction from source.
