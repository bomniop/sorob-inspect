# SorobInspect

Inspect, validate, and diff Soroban WASM artifacts from the command line.

## What this tool does today

- `inspect` — parse a `.wasm` file and report imports (with structured function/memory/table/global details), exports, custom sections, defined function signatures, a module-structure summary (memory limits, table bounds, global types, data/element segment counts, start function), a per-function code-body metrics block (body size, locals, operator count, instruction inventory, control nesting), the static direct-call graph, defined-function reachability, and a consolidated summary rollup of those counts.
- `validate` — run generic WASM validation, detect Soroban contract markers (`contractspecv0`, `contractenvmetav0`, `contractmetav0`), decode the contract spec into structured data (functions, params, return types, UDTs, events), decode the contract's declared **environment interface version** from `contractenvmetav0`, and decode the **contract metadata** (SDK toolchain version strings) from `contractmetav0`, all via `stellar-xdr`.
- `diff` — structural diff (imports/exports/custom sections) plus spec-level compatibility diff when both sides decode successfully.

Stable JSON output is available for every command via `--json`.

## What this tool does NOT do yet

- Simulate or execute Soroban contracts.
- Claim semantic equivalence — compatibility is structural only.

## Install

```sh
cargo install --locked --git https://github.com/bomniop/sorob-inspect.git
```

Or from source:

```sh
cargo build --release
# binary at target/release/sorob-inspect
```

## Usage

```sh
# Inspect a WASM artifact
sorob-inspect inspect target/wasm32-unknown-unknown/release/contract.wasm

# Inspect + JSON
sorob-inspect inspect contract.wasm --json

# Validate + decode contract spec
sorob-inspect validate contract.wasm
sorob-inspect validate contract.wasm --json

# Structural + spec-level diff between two artifacts
sorob-inspect diff old.wasm new.wasm
sorob-inspect diff old.wasm new.wasm --json
```

## Contract-spec decoding

The `contractspecv0` custom section is decoded using the official `stellar-xdr`
crate (30.0.0) with the same resource limits as `soroban-spec` (depth 500,
16 MiB). Decoded data is exposed in the `spec` field of the `validate` output
and includes:

- Function names, parameter names/types, return types
- User-defined type declarations (structs, unions, enums, error enums, events)

## Spec/export consistency (`validate`)

`validate` also compares the decoded spec against the module's raw WASM
exports and reports a `consistency` object. One rule is implemented:

- `spec_function_export_missing` — the spec declares function `X` but the
  module has no same-named WASM function export. The host resolves a contract
  invocation by looking up the WASM export whose name equals the function
  symbol, and fails with `MissingValue` ("trying to invoke non-existent
  contract function") when absent (`soroban-env-host 28.0.2`
  `src/vm.rs:286-301`). So the name equality is enforced by the host, not
  assumed.

The `__constructor` export is exempt: the host explicitly permits a contract
with no constructor (`src/host/lifecycle.rs:22`, `121-131`).

Everything else is deliberately not compared:

- **Extra raw WASM exports are never flagged.** Nothing requires every export
  to be described by the spec; internal helpers and linker-provided exports
  are normal. They are listed informationally under `unmatched_exports`.
- **Signature/ABI comparison is `not_checked`.** Name equality is host-enforced,
  but signature compatibility is not verifiable from the spec's type vocabulary
  plus the WASM type section alone.

The report has a `status` field — `checked`, or `not_applicable` (with a
`reason`) when there is no decodable spec. `checked` plus empty `findings`
means no implemented rule reported a mismatch, not that the ABI is compatible;
`not_checked` lists the areas that were never evaluated.

## Duplicate contract sections (`validate`)

`validate` counts `contractspecv0` and `contractenvmetav0` custom sections
and reports duplicates as a `duplicate_sections` diagnostic — stable code
`duplicate_contract_section`, with the occurrence count and a confirmation
that the first section is used:

```json
"duplicate_sections": [{ "code": "duplicate_contract_section", "section": "contractspecv0", "occurrences": 2, "message": "Found 2 `contractspecv0` custom sections; the first section is used and the rest are ignored." }]
```

The first section always wins (a compatibility decision); only visibility is
added — a second section the artifact author intended, or a broken toolchain
merge, is no longer silent. Normal modules — one or no such section — carry
no `duplicate_sections` field at all, in either output mode. Text output
prints the same message as a `duplicate contract section:` line and in the
summary.

## Environment interface version (`validate`)

`validate` also decodes `contractenvmetav0`, the section carrying the contract's
declared environment interface version, and reports it as `env_meta`:

```json
"env_meta": { "status": "decoded", "protocol": 28, "pre_release": 0, "diagnostic": "..." }
```

- `status` is `decoded` when the section's first `ScEnvMetaEntry` is an
  `SC_ENV_META_KIND_INTERFACE_VERSION`, or `undecodable` when the section exists
  but cannot be read (with an `error` explaining why).
- `protocol` / `pre_release` are present only when `status` is `decoded`.
- `diagnostic` is present only when `status` is `decoded`, and carries the
  host's acceptance rule plus the inputs needed to evaluate the version. It is
  guidance, **not** a verdict (see below).
- When the module has no `contractenvmetav0` section the field is omitted
  entirely — absence is not reported as a zero version.

This mirrors the host's own rule: `soroban-env-host 30.0.1`
(`src/vm/parsed_module.rs:458-486`, `check_meta_section`) requires the section
and its first entry to be an interface version, then validates `protocol` /
`pre_release` against the ledger protocol (`:308-387`,
`check_contract_interface_version`).

Protocol 30 evidence is intentionally bounded: a real soroban-sdk 30.0.0 /
stellar-cli 30.0.1 fixture covers env-meta 30/0, long UDT/event names,
duplicate-name disambiguation, UDT/event/error decoding, `MuxedAddress`, and
structural reporting of ML-DSA imports `c.A`, `c.B`, and `c.C`. It does not
prove host acceptance, host-import signature/protocol validation, ABI
compatibility, or every Protocol 30 artifact. Generic Wasm validation with
all wasmparser features is not host compatibility evidence.

### Why there is no compatibility verdict for the version

SorobInspect reports the declared version and explains how it is evaluated; it
does not decide acceptance. The host's check
(`check_contract_interface_version`) compares `got_proto` (the module's declared
protocol) against `want_proto = min(curr_ledger_protocol, host_protocol)`:

| Condition | Host outcome |
| --- | --- |
| `got_proto > want_proto` | rejected — "contract protocol number is newer than host" |
| `got_proto == want_proto` | accepted only when `pre_release` equals the host's compiled `pre_release` |
| `got_proto < want_proto` | accepted only when `pre_release` is `0` (older protocols are finalized) |

Evaluating this needs two inputs SorobInspect has no access to: the target
network's current ledger protocol, and the running host's compiled interface
version. The CLI accepts neither, and this tool does not perform a network
lookup to guess them. Rather than emit an unsound verdict, the decoded value is
reported with the `diagnostic` text above so the operator can evaluate it
against their target network.

### Compatibility assessment (`--target-protocol`)

The operator can request an explicit assessment by supplying the target
network's current ledger protocol. This applies the **exact** host rule above
using operator-supplied numbers — it is **not** a live-network verification, and
this tool never performs a network lookup on its own.

```json
"env_meta": {
  "status": "decoded",
  "protocol": 28,
  "pre_release": 0,
  "diagnostic": "...",
  "assessment": {
    "verdict": "rejected",
    "reason": "contract protocol number is newer than host",
    "inputs": { "curr_ledger_protocol": 27, "host_protocol": 27, "host_pre_release": 0 },
    "got_protocol": 28,
    "got_pre_release": 0,
    "want_protocol": 27
  }
}
```

Flags (on `validate` and `diff`; identical validation in both):

- `--target-protocol <N>`: target network's current ledger protocol. Required
  to enable the assessment. Must be `>= 1`.
- `--host-protocol <M>`: host's compiled protocol. Defaults to `--target-protocol`
  (a host that supports the network's protocol). Requires `--target-protocol`.
- `--host-pre-release <R>`: host's compiled pre-release. Defaults to `0` (a stable
  host). Requires `--target-protocol`.

`verdict` is `accepted`, `rejected`, or `not_applicable` (when the section is
absent or undecodable). When no `contractenvmetav0` section exists, the
assessment reports `NOT ASSESSED`. The `reason` echoes the host's exact
rejection message. Without `--fail-if-rejected`, the assessment is informational
only (grep `env_meta.assessment.verdict` in CI if you need a gate).

#### Exit-code gate (`--fail-if-rejected`)

`--fail-if-rejected` exits non-zero when the explicit assessment is `rejected`.
It requires `--target-protocol`; it does NOT fire on `not_applicable`
(missing/undecodable metadata). It is independent of `--fail-on-breaking`
(spec-level verdict). When both flags are specified, either applicable failure
condition exits 1.

- `validate`: fails when the single module's assessment is `rejected`.
- `diff`: fails when either side's assessment is `rejected`.
- `not_applicable` / `not_assessable` (no `--target-protocol` supplied, or a
  side has no decodable version) never triggers the gate.

#### Assessing both sides of a `diff`

`diff` applies the **same** inputs to both modules and adds a `transition`
summary alongside the per-side verdicts, so an upgrade can be judged in one
command:

```json
"env_meta": {
  "status": "changed",
  "transition": "rejected_to_accepted",
  "old": { "protocol": 28, "assessment": { "verdict": "rejected", "...": "..." } },
  "new": { "protocol": 27, "assessment": { "verdict": "accepted", "...": "..." } }
}
```

`transition` is one of `accepted_to_accepted`, `accepted_to_rejected`,
`rejected_to_accepted`, `rejected_to_rejected`, or `not_assessable`. It is
`not_assessable` when no `--target-protocol` was supplied **or** when either side
has no decodable version — a missing or undecodable section is never reported as
`rejected`. The assessment is deliberately kept out of the spec-level verdict, so
`--fail-on-breaking` continues to gate only spec compatibility.


Argument validation (all non-zero exit, no report):

- `--host-protocol`/`--host-pre-release` without `--target-protocol`.
- `--target-protocol 0` or `--host-protocol 0`.
- `--target-protocol` greater than `--host-protocol` (a host cannot validate a
  network running a newer protocol than itself).

The assessment is only as reliable as the operator-supplied protocol values:
this is an offline check of the decoded version against declared numbers, not a
probe of the running network.

## Contract metadata (`validate`)

`validate` also decodes `contractmetav0`, the section carrying the SDK
toolchain version strings of the artifact builder (e.g. `rsver`, the rustc
version, and `rssdkver`, the soroban-sdk version plus its git revision), and
reports it as `meta`:

```json
"meta": { "status": "decoded", "entries": [{ "key": "rsver", "val": "1.99.0" }, { "key": "rssdkver", "val": "28.0.0#48d50671…" }] }
```

- `status` is `decoded` when every entry read cleanly, `undecodable` when the
  section exists but its XDR framing could not be read (with an `error`
  explaining why), or `not_applicable` when the module has no `contractmetav0`
  section at all (with a `reason`).
- `entries` is present only when `status` is `decoded`, in section order;
  duplicate keys are kept as-is. The field is **always present** in the
  report, unlike `env_meta`, so a missing section is distinguishable from a
  broken one.
- Text output lists the entries as `key = value` lines, and the summary names
  them (`Contract metadata: rsver=1.99.0, rssdkver=28.0.0#…`).
- Two `contractmetav0` sections are normal — the SDK emits one and
  `stellar contract build` appends a second (`cliver`) — so they are **not**
  reported by the duplicate-section diagnostic. Entries from all metadata
  sections are concatenated in section and entry order, including `cliver`
  and `source_repo` when present; duplicate keys are preserved. If any
  section is empty or malformed, the whole metadata report is
  `undecodable` with no partial entries and identifies the section position.

This is structural reporting only: the tool reports which SDK version built
the artifact, never whether that version is "too old" or "vulnerable".

## Compatibility diff rules

The `diff` command reports structural changes (imports/exports/custom sections)
and, when both specs decode, a spec-level compatibility verdict with these rules:

| Change | Verdict |
|--------|---------|
| Function added | non-breaking |
| Function removed | breaking |
| Param count changed | breaking |
| Param type changed | breaking |
| Param renamed (positional callers) | non-breaking |
| Return type changed | breaking |
| UDT added | non-breaking |
| UDT removed | breaking |
| Struct field added / removed / type changed | breaking |
| Struct field renamed | breaking (reported as removal + addition) |
| Enum or union variant added | non-breaking |
| Enum or union variant removed | breaking |
| Enum/error-enum discriminant changed | breaking |
| Union tuple-case payload types changed | breaking |
| Union case kind changed (void ↔ tuple) | breaking |
| Discriminant present on only one side | unknown |
| UDT kind changed (e.g. struct → enum) | breaking |
| Event added | non-breaking |
| Event removed | breaking |
| Event param added / removed / type changed / location changed | breaking |
| Event param renamed | breaking (reported as removal + addition) |
| Event topic list or data format changed | breaking |
| One or both specs fail to decode | unknown (never guessed) |

Semantic equivalence is NOT inferred from matching names alone.

`unknown` is emitted whenever the decoded specs do not carry enough information
for a definite verdict (e.g. a discriminant present on only one side). It is
never downgraded to `non-breaking`.

### Structural export comparison

The `structural_exports` field in the diff JSON reports changes to the raw WASM
exports (function, memory, table, global), resolved by signature or bounds.
This comparison is **independent of `contractspecv0`**: it works even when one
or both modules lack a decodable Soroban spec, and it is not folded into the
spec-level compatibility verdict.

```json
"structural_exports": {
  "compatibility": "breaking",
  "changes": [
    {
      "name": "hello",
      "kind": "function",
      "change": "removed",
      "compatibility": "breaking",
      "old": "(i64) -> (i64)",
      "new": null
    },
    {
      "name": "describe",
      "kind": "function",
      "change": "added",
      "compatibility": "non-breaking",
      "old": null,
      "new": "(i64) -> (i64)"
    }
  ]
}
```

Comparison rules:

| Change | Classification | Rationale |
|--------|----------------|-----------|
| Export added | non-breaking | New symbol; existing callers unaffected |
| Export removed | breaking | Existing callers lose access |
| Export signature/bounds changed | breaking | Callers compiled against the old shape break |
| Signature unresolvable | unknown | Cannot be classified without inventing a signature |

**Scope and limitations:**

- Exports are keyed by **name + external kind**, not by type index. An index
  is a position in the declaring module's own type section, so it is not a
  stable semantic identifier across independently compiled modules.
- A function export is compared by its *resolved* signature string (already
  computed by `sorob-inspect` from the module's type section through the full
  function index space, imports included). When the signature cannot be
  resolved the change is reported as `unknown` rather than being guessed.
- Memory, table, and global exports are compared by their collected bounds or
  value type (`min`, `max`, `is64`, `shared`, `mutable`, etc.).
- The aggregate `compatibility` is `breaking` when any change is breaking,
  `unknown` when there are no breaking changes but at least one is unknown,
  `non-breaking` when every change is an addition, and `identical` when there
  are no changes.
- `--fail-on-breaking` continues to gate only the spec-level verdict. Structural
  export changes do not change the exit code.
- The legacy `exports_added` / `exports_removed` lists use the same name +
  external-kind identity. A Wasm index is displayed for genuinely added or
  removed exports, but an index shift alone is not an addition/removal.

## Compatibility findings (inspect)

`inspect` emits a `findings` array in the JSON `analysis` object. Each finding
has a stable `code`, a `severity` (`incompatible` | `unsupported` | `unknown`),
and a `message`. An empty array means no finding was raised — it does **not**
mean the module is guaranteed Soroban-compatible.

| Code | Severity | Rule and evidence |
|------|----------|-------------------|
| `float_ops` | incompatible | Soroban host rejects WASM containing float instructions. Detected by validating the module with `floats: false` and observing a failure that the unrestricted validator accepts. Evidence: `soroban-env-host` pre-validates every uploaded module with `wasmparser::validate` (`src/vm/parsed_module.rs`) and its e2e suite asserts float WASM upload fails (`test_wasm_upload_failure_due_to_unsupported_wasm_features`). |
| `memory64` | unsupported | A memory declared with 64-bit indices. The host's pre-validation uses default `wasmparser` feature flags, where `memory64` is off by default. |
| `export_unresolvable` | unknown | An exported symbol whose resolved description is unavailable. For a function export the signature could not be resolved from the module's type section; for a memory/table/global export the corresponding detail was not collected. Reported as `unknown`, never as breaking: an unresolved signature is a limitation of the input, not evidence of a defect. |

### Single-module export observations vs. baseline-relative changes

`inspect` reports only what a single module establishes on its own. It never
emits `export_added`, `export_removed`, or `export_signature_changed`, because
those require a comparison baseline that one module cannot provide. Use `diff`
against a reference module for baseline-relative changes; see
[Structural export comparison](#structural-export-comparison).

Rules deliberately **not** implemented, because the repository has no verified
Soroban rule for them: SIMD, threads, exceptions, GC, component model, tail
calls, and multi-memory. These produce no finding rather than a guess.

`unsupported` means the feature is outside what the host's pre-validation
accepts. `incompatible` means a documented or tested rejection. Neither is
inferred from metadata alone — both come from running a validator.

### Export inventory

`inspect` also emits `export_inventory` in the JSON `analysis` object: a
deterministic snapshot of the module's exported public surface, derived from
the module's own export section — **not** from `contractspecv0`. It is present
only when the module has at least one export; a module with no exports omits
the field entirely, which is a distinct state from an empty inventory.

```json
"export_inventory": {
  "counts_by_kind": [
    { "kind": "function", "count": 1 },
    { "kind": "global", "count": 1 },
    { "kind": "memory", "count": 1 }
  ],
  "functions": [
    { "name": "hello", "signature": "(i64) -> (i64)" }
  ],
  "total": 3
}
```

- `counts_by_kind` — export counts per external kind, sorted by kind name.
- `functions` — exported functions, sorted by export name. `signature` is the
  resolved signature string, or `null` when it could not be resolved from the
  module's type section (the same condition reported as an `export_unresolvable`
  finding).
- `total` — total export count across all kinds.

The signature is the semantic identity of a function export. Raw type indices
are never used: an index is only a position in the declaring module's own type
section, so independently compiled modules can assign different indices to
equivalent signatures.

This inventory is an observation of raw WASM exports, **not** a claim that
every export is part of the Soroban contract ABI. The contract-spec interface
is reported separately by `validate`. Baseline-relative change detection
(added/removed/changed exports) is `diff`'s job; see
[Structural export comparison](#structural-export-comparison).

#### Text output

`inspect` prints the same inventory in human-readable form under
`--- export inventory ---`:

```
--- export inventory ---
  total exports: 3
  function: 1
  global: 1
  memory: 1
  fn hello (i64) -> (i64)
```

When a function signature cannot be resolved, the text output shows
`fn <name> (signature unresolved)` — no fabricated signature or raw type index
is printed. A module with no exports omits the section entirely, which is
different from a module whose exports all resolve.

### Coverage

The `analysis` object also carries a `coverage` field distinguishing checks
that ran from areas never evaluated:

```json
{
  "checked": ["float_ops"],
  "not_checked": [
    "component_model", "exceptions", "gc", "memory64",
    "multi_memory", "simd", "tail_calls", "threads"
  ]
}
```

- `checked` — areas where a rule actually ran. `float_ops` appears here only
  when the module validated successfully and the float-restricted validator
  probe was executed against it.
- `not_checked` — compatibility areas with no implemented rule. These are
  never evaluated and never produce findings.

An empty `findings` array together with a non-empty `not_checked` list means
no implemented rule reported a finding, but Soroban compatibility is NOT
established for the unchecked areas.

### Import details

Each entry in the `imports` array carries the pre-existing `module`, `name`,
and `kind` fields plus optional structured detail objects, present only for
the matching import kind:

- `type_index` + `type_sig` — functions. `type_index` is the module's type
  section index; `type_sig` is the rendered signature. Signatures are
  rendered by the project's own stable ValType renderer, not by
  wasmparser's `Debug` impl, so they do not change with a `wasmparser`
  upgrade: numeric types render as `i32`, `i64`, `f32`, `f64`, `v128`,
  nullable references as `funcref`, `externref`, `anyref` (and the other
  short names), non-nullable references as `(ref func)`, and concrete
  references as `(ref null 0)` / `(ref 0)`.
- `memory` — memories. `min_pages` and, when declared, `max_pages`; `is64`
  and `shared` reflect the limits flags. `max_pages` is absent when no
  maximum is declared (never inferred, never `0`).
- `table` — tables. `element_type`, `min_size` and, when declared,
  `max_size`.
- `global` — globals. `value_type` and `mutable`.

Fields for other kinds are omitted, so a function import never carries a
`memory` object. Value types render as wasmparser's debug names (`I32`,
`I64`, `F32`, `F64`, `V128`, `externref`, `funcref`).

### Export details

Each entry in the `exports` array carries the pre-existing `name`, `kind`,
and `index` fields plus optional structured detail objects, present only
for the matching export kind:

- `type_index` + `type_sig` — functions.
- `memory` — memories, same shape as import memory details.
- `table` — tables, same shape as import table details.
- `global` — globals, same shape as import global details.

Export `index` values are resolved against the full WASM index space:
imports occupy the lowest indices of each kind's space, followed by locally
defined items. An exported memory at index 1 in a module with one imported
memory therefore reports the defined memory's bounds, not the import's.
Unresolvable indices (e.g. a tag export) keep only the pre-existing fields.

### Interface summary

The `inspect` report now includes a top-level `interface` object — a
concise developer overview derived from the already-resolved import/export
lists (no reparsing, no re-resolution):

- `imports_by_kind` / `exports_by_kind` — per-kind counts (`function`/`memory`/
  `table`/`global`), sorted by kind name for deterministic output.
- `exported_functions` / `imported_functions` — function entries with their
  signature (`() -> ()` etc.) or `null` when unresolvable.
- `exports` — every export name paired with its resource kind, in declaration
  order.
- `has_contract_spec` — whether a `contractspecv0` custom section was detected.

Contract-spec functions (from `validate`) and raw WASM exports are two
distinct views and are never merged: `exported_functions` lists only raw
WASM function exports.

### Start function

`inspect` reports a module's start section under `structure`:

```json
{
  "structure": {
    "start_func": 2,
    "start_function": {
      "index": 2,
      "resolution": "defined",
      "function": { "declared_index": 0, "signature": "() -> ()" }
    }
  }
}
```

- `start_func` — the raw function index from the start section. Omitted
  entirely when the module has no start section; absence is never encoded
  as index `0`.
- `start_function.resolution` — `"imported"`, `"defined"`, or `"invalid"`.
- `start_function.import` — `{ "module", "name" }`, present only for
  `"imported"`.
- `start_function.function` — `{ "declared_index", "signature" }`, present
  only for `"defined"`. `declared_index` is the 0-based position among
  *defined* functions, not the raw WASM index.

Index resolution follows the WASM function index space: imported functions
occupy the lowest indices, then locally defined functions in declaration
order. A start index below the imported-function count resolves to the
matching import; an index at or above it resolves to a defined function.
An index that names no function at all is reported as `"invalid"` rather
than being silently dropped or panicking.

Limitations:

- The tool reports *what* the start section declares. It does not claim a
  start function is invalid for Soroban — no such rule is established by
  the evidence this tool relies on, so no compatibility finding is emitted.
- `"invalid"` only means the index does not name a function in this module's
  index space. Whether the host would reject the module is not decided here.
- A malformed start section (truncated or otherwise unparseable) is
  rejected as malformed input, consistent with the rest of the parser.

### Data segments

`inspect` reports per-segment detail under `structure.data_segment_details`,
in declaration order. The existing aggregate count
(`structure.data_segments`) is unchanged.

```json
{
  "structure": {
    "data_segments": 2,
    "data_segment_details": [
      {
        "index": 0,
        "mode": "active",
        "memory_index": 0,
        "offset": { "const": { "value": 42 } },
        "payload_len": 5
      },
      { "index": 1, "mode": "passive", "payload_len": 0 }
    ]
  }
}
```

- `index` — 0-based position in the data section (declaration order).
- `mode` — `active` or `passive`, as parsed. The reference-interpreter
  "declared" form has no representation in wasmparser 0.121.2, so it is
  never emitted.
- `memory_index` — present for active segments only; absent for passive
  segments.
- `offset` — present for active segments only. Represented conservatively:
  - `{ "const": { "value": N } }` for a single `i32.const` / `i64.const`.
  - `{ "global_get": { "global_index": X } }` for a single `global.get`.
    The global's value is not evaluated, so it is never reported as a
    constant.
  - `{ "unsupported": { "reason": "..." } }` for any other form. The tool
    never guesses an evaluated offset.
- `payload_len` — payload byte length. **Payload bytes are never emitted.**
- The field is omitted entirely when the module has no data section.

Limitations:

- Offsets are reported as written, not evaluated. A `global.get` offset
  stays a reference; this tool does not compute globals.
- Segment metadata says nothing about runtime memory contents, contract
  storage state, or Soroban compatibility. No such inference is made.
- The parser rejects a data segment with an invalid flags byte as malformed
  input, consistent with the rest of the module parser.

## JSON schema notes

`diff --json` emits a top-level object with a `schema_version` integer that
identifies the shape of the JSON document. The current value is `1`. Consumers
should treat an unrecognised (higher) `schema_version` as a signal that fields
may have been added, renamed, or removed, and handle it deliberately rather than
assuming the shape documented here still applies.

This is a version marker, not a formal stability guarantee: fields may be added
in a backward-compatible way within a version, but a change to `schema_version`
means the shape changed.

`spec.types[].cases` is an array of objects (not strings):

```json
{ "name": "Circle", "kind": "tuple", "payload": ["U32"] }
{ "name": "A", "kind": "enum", "value": 0 }
{ "name": "Unit", "kind": "void" }
```

- `kind`: `"void"` | `"tuple"` | `"enum"` | `"error_enum"`.
- `payload`: union tuple-case payload types, omitted when empty.
- `value`: discriminant for enum/error-enum cases, omitted when the spec form
  carries none (union cases).

`spec.types_changed[].uncertain` is emitted only when true, marking changes that
forced the overall `unknown` verdict.

### Environment interface-version diff

`diff --json` reports each side's `contractenvmetav0` environment interface
version under an `env_meta` key. This is a **distinct signal** — it is *not*
folded into the `spec.compatibility` verdict. An interface-version change is
not classified as breaking or non-breaking: whether a given `protocol` /
`pre_release` is acceptable depends on the target network's ledger protocol,
which this tool does not know.

```json
"env_meta": {
  "status": "changed",
  "old": { "status": "decoded", "protocol": 28, "pre_release": 0, "diagnostic": "..."},
  "new": { "status": "decoded", "protocol": 27, "pre_release": 1, "diagnostic": "..."}
}
```

Each decoded side carries the same `diagnostic` guidance as `validate`; a version
change is reported as a distinct signal, not as a breaking/non-breaking
verdict (see [Why there is no compatibility verdict](#why-there-is-no-compatibility-verdict-for-the-version)).

`status` (and the `old`/`new` reports, omitted when that module has no
`contractenvmetav0` section) is one of:

- `identical` — both sides decoded the same `protocol` and `pre_release`.
- `changed` — both sides decoded but values differ.
- `added` — only the new module declares a version.
- `removed` — only the old module declares a version.
- `absent_both` — neither module has a `contractenvmetav0` section.
- `old_undecodable` / `new_undecodable` / `undecodable_both` — the section was
  present but could not be decoded.

Because `--fail-on-breaking` gates only the spec-level verdict, an interface-
version change never changes the `diff` exit code.

`spec.events[]` carries the event's data format in `data_format`, decoded from
the spec XDR (`ScSpecEventDataFormat`). All three values are represented:

- `"single_value"` — the `data` segment is a single value
- `"vec"` — the `data` segment is a vector of values
- `"map"` — the `data` segment is a map from symbols to values

Changing an event's `data_format` between any of these is reported as breaking
(see the compatibility table above).

## Output format

- Human-readable text by default.
- `--json` emits pretty-printed JSON suitable for piping into `jq` or other tooling.
- The `inspect` JSON output includes a `structure` object (when the module has
  any) with `memories`, `tables`, `globals` (each with `mutable` and
  `value_type`), `data_segments`, `element_segments`, and optional `start_func`.
- Custom sections are reported twice: `custom_sections` (name + payload length)
  and, additively, `custom_section_details` (index, name, payload length, and
  classification). Example:

```json
"custom_section_details": [
  { "index": 0, "name": "name", "len_bytes": 12, "classification": "name" },
  { "index": 1, "name": "dSYM", "len_bytes": 64, "classification": "unknown" }
]
```

  `len_bytes` is the data payload length only — the bytes after the encoded
  section name, excluding the name and the section header. `classification` is
  derived from the name alone: `name`, `producers`, or `unknown`. It carries no
  trust or security meaning. The array is omitted entirely when the module has
  no custom sections.
- Defined-function bodies are reported in `code_body_metrics` when the module
  has any. Example:
- The `inspect` JSON output includes a `types` array (when the module
  declares at least one non-function type — array, struct, or module type)
  listing every declared type signature in declaration order, so GC
  composite types are visible with full detail, e.g. `(struct (field i32)
  (field (mut i64)))` and `(array (mut funcref))`. The list is
  index-aligned with the type section, so a concrete reference such as
  `(ref null 0)` can be resolved against it. Modules declaring only
  function types omit the field entirely (their signatures already surface
  via `exports` / `functions`), so their output is unchanged.

```json
"code_body_metrics": [
  {
    "defined_index": 0,
    "function_index": 0,
    "signature": "(i32) -> i32",
    "body_len_bytes": 4,
    "local_decl_count": 0,
    "local_total": 0,
    "operator_count": 1,
    "max_control_depth": 0,
    "instruction_inventory": {
      "compare": 1
    }
  }
]
```

  `body_len_bytes` is the encoded size of the body (locals + operators,
  excluding the body-size prefix). `local_decl_count` is the number of distinct
  `count:type` pairs; `local_total` is the sum of all counts. `operator_count`
  excludes the function-body `end` operator. `max_control_depth` counts only
  `block`, `loop`, and `if` nesting.

  `instruction_inventory` is an additive per-function map of instruction-family
  names to counts. Each operator is counted in exactly one family; the
  classifications are exclusive (not overlapping). The map is omitted when empty.
  Families:

  | family | operators |
  |---|---|
  | `control` | `block`, `loop`, `if`, `else`, `end`, `br`, `br_if`, `br_table`, `return`, `call`, `call_indirect`, `return_call`, `return_call_indirect`, `br_on_null`, `br_on_non_null` |
  | `call` | `call`, `call_indirect`, `return_call`, `return_call_indirect`, `call_ref`, `return_call_ref` |
  | `local` | `local.get`, `local.set`, `local.tee` |
  | `global` | `global.get`, `global.set` |
  | `load` | all `i32/i64/f32/f64` load and extended-load variants |
  | `store` | all `i32/i64/f32/f64` store and extended-store variants |
  | `memory` | `memory.size`, `memory.grow` |
  | `bulk` | `memory.init`, `memory.copy`, `memory.fill`, `data.drop`, `table.init`, `table.copy`, `elem.drop` |
  | `table` | `table.fill`, `table.get`, `table.set`, `table.grow`, `table.size` |
  | `const` | `i32.const`, `i64.const`, `f32.const`, `f64.const`, `v128.const` |
  | `reference` | `ref.null`, `ref.is_null`, `ref.func`, `ref.eq`, `ref.as_non_null` |
  | `gc` | struct/array ops, ref-test/cast, i31, `any.convert_extern`, `extern.convert_any` |
  | `compare` | integer and float eq/ne/lt/gt/le/ge, `i32.eqz` |
  | `numeric` | integer and float arithmetic (add/sub/mul/div/rem/and/or/xor/shift/rot, abs/neg/ceil/floor/trunc/nearest/sqrt/min/max/copysign) |
  | `conversion` | wrap, extend, trunc (trapping and saturating), reinterpret, promote/demote |
  | `select` | `select`, `typed.select` |
  | `misc` | `drop`, `nop`, `unreachable` |
  | `atomic` | all `threads`-proposal atomic load/store/rmw/fence ops |
  | `simd` | all `simd` and `relaxed_simd` `0xFD` operators |
  | `other` | any operator not classified above (should not occur with pinned wasmparser versions) |

  The function-body `end` operator is excluded from both `operator_count` and
  the inventory. The array is omitted when the module has no defined functions.
  These are static structural counts — they are not gas estimates,
  execution-time proxies, complexity scores, or security signals.

- Direct call edges are reported per defined function in `direct_calls`, plus
  indirect/reference call-site counters. Example:

```json
"code_body_metrics": [
  {
    "defined_index": 0,
    "function_index": 2,
    "operator_count": 3,
    "direct_calls": [
      { "callee_index": 0, "call_count": 1,
        "resolution": { "kind": "imported", "module": "env", "name": "put" } },
      { "callee_index": 3, "call_count": 2,
        "resolution": { "kind": "defined", "defined_index": 1 } }
    ],
    "indirect_call_sites": 1
  }
]
```

  `direct_calls` has one entry per *distinct* callee, sorted by callee index,
  with `call_count` aggregating repeated call sites to the same target.
  `resolution` is one of:

  | kind | meaning |
  |---|---|
  | `imported` | callee is a function import; carries `module` and `name` |
  | `defined` | callee is a locally defined function; carries `defined_index` |
  | `invalid` | the callee index names no function in the index space |

  `call_indirect` / `return_call_indirect` sites are counted in
  `indirect_call_sites`; `call_ref` / `return_call_ref` sites in
  `reference_call_sites`. Neither produces an edge — the callee is a runtime
  value or a type, not a static index, so no target is invented. Both counters
  are omitted when zero, as is `direct_calls` when empty.

- Structural complexity metrics are reported per defined function alongside the
  fields above. All are derived from the same operator traversal as
  `operator_count`, so they stay consistent with it:

  | field | exact definition |
  |---|---|
  | `basic_block_count` | Number of *syntactic* basic blocks. A block starts at each "leader": the body's first operator, the operator after each `block` / `loop` / `if`, each `else`, each `end`, and the operator after each `br` / `br_if` / `br_table` / `return` / `unreachable`. `call` and its variants are not boundaries. Branch targets are not resolved to instructions, so this is a syntactic count, not a control-flow-graph block count. |
  | `conditional_branch_count` | `br_if` sites plus `if` constructs. Each is a two-way decision. |
  | `unconditional_branch_count` | `br`, `br_table`, `return`, and `unreachable` sites — each transfers control unconditionally. |
  | `loop_count` | `loop` constructs. |
  | `if_count` | `if` constructs (a subset of `conditional_branch_count`; the rest is `br_if`). |
  | `max_control_depth` | Reused unchanged: maximum nesting depth of `block` / `loop` / `if`. |
  | `direct_call_site_count` | `call` + `return_call` occurrences, counting repeats. Distinct from `direct_calls.len()` (distinct callees). |
  | `cyclomatic_complexity` | `1 + if_count + br_if_count + br_table_count`. |

  The cyclomatic figure is an **estimate**, not a control-flow-graph
  computation: each `br_table` counts as a single decision point regardless of
  how many targets it names, and `br` / `return` / `unreachable` are not
  decision points.

  These metrics describe the shape of the code as written. They are **not**
  measures of execution cost, runtime performance, security, or exploitability,
  and they do not account for what a call actually does at runtime.

- Static reachability is reported in `reachability` when the module defines at
  least one function. Example:

```json
"reachability": {
  "roots": [
    { "kind": "export", "name": "entry", "function_index": 0,
      "resolution": "defined", "defined_index": 0 }
  ],
  "reachable_defined": [0, 1, 2],
  "unreachable_defined": [3]
}
```

  **Root selection** is deliberately conservative — only two kinds:

  | kind | when it is a root |
  |---|---|
  | `start` | the WASM start section is present and its index is valid |
  | `export` | an export whose `kind` is `function` |

  No root is invented for runtime callbacks, indirect calls, reference calls,
  host invocation, or framework-specific entry points.

  `roots` is ordered with the start function first, then exports by function
  index. Each root carries its `resolution`: `defined` (with `defined_index`),
  `imported` (no defined index — imported functions have no body in this
  module and are not traversed), or `invalid` (no function at that index).

  Traversal follows direct `call` / `return_call` edges only, breadth-first,
  using the already-decoded `direct_calls` graph — the module is never
  reparsed. `reachable_defined` and `unreachable_defined` are sorted by
  defined index; empty lists are omitted.

  **"Unreachable" means only "not reached from the selected static roots."**
  It is not a dead-code judgement and not a safe-to-remove signal. A function
  reached at runtime through `call_indirect`, `call_ref`, host invocation, or a
  framework's own entry points will legitimately appear unreachable here.
- Every error path prints to stderr and exits with a non-zero status.

### Consolidated summary

`inspect` emits a top-level `summary` object — a deterministic, additive rollup
of facts already computed above. It never reparses the module and adds no new
analysis; its job is to let a consumer read the headline counts without walking
the underlying arrays.

```json
{
  "summary": {
    "custom_section_count": 1,
    "imported_function_count": 0,
    "exported_function_count": 1,
    "defined_function_count": 2,
    "total_function_count": 2,
    "total_body_bytes": 9,
    "total_operator_count": 3,
    "total_local_count": 0,
    "instruction_family_totals": { "control": 2, "misc": 1 },
    "has_contract_spec": true,
    "structure": {
      "memory_count": 1,
      "table_count": 0,
      "global_count": 0,
      "data_segment_count": 0,
      "element_segment_count": 0,
      "has_start_function": false
    },
    "reachability": {
      "root_count": 1,
      "reachable_defined_count": 2,
      "unreachable_defined_count": 0
    },
    "analysis_finding_count": 0
  }
}
```

Field semantics:

- `custom_section_count` — mirrors `custom_sections.len()`.
- `imported_function_count` — `imports` entries whose `kind` is `"function"`.
- `exported_function_count` — `exports` entries whose `kind` is `"function"`.
- `defined_function_count` — mirrors `code_body_metrics.len()`.
- `total_function_count` — `imported_function_count + defined_function_count`;
  the size of the module's function index space.
- `total_body_bytes` — sum of `code_body_metrics[].body_len_bytes`.
- `total_operator_count` — sum of `code_body_metrics[].operator_count` (each
  function-body `end` already excluded per-function, so excluded here too).
- `total_local_count` — sum of `code_body_metrics[].local_total`.
- `instruction_family_totals` — per-family sum of each body's
  `instruction_inventory`; families are exclusive, so the values sum to
  `total_operator_count`. Omitted when empty.
- `has_contract_spec` — mirrors `interface.has_contract_spec`.
- `structure` — mirrors the resolved `structure` object; omitted when the module
  has no memories, tables, globals, segments, or start function.
- `reachability` — mirrors the resolved `reachability` object; omitted when the
  module defines no functions. `unreachable_defined_count` is not a dead-code
  judgement.
- `analysis_finding_count` — number of findings in `analysis`; omitted when
  `analysis` is not populated (the library-level `inspect` does not run it; the
  CLI `inspect` command does).

## Compatibility notes (unreleased)

Changes since v0.2.0 that consumers should be aware of. The JSON shape stays
structurally compatible (`schema_version` remains `1`; no fields were renamed
or removed), but output **semantics** changed in the cases below — do not
assume every value is identical to v0.2.0 for the same input.

- **MSRV raised to Rust 1.87** (`rust-version = "1.87"`), because
  `stellar-xdr` 30 requires it.
- **Protocol 30 evidence is limited.** `stellar-xdr` was upgraded to 30.0.0
  and a self-built Protocol 30 fixture (env-meta 30/0, 61-byte UDT name,
  33-byte event name, `State`/`State2`, `MuxedAddress`, structural ML-DSA
  imports) decodes without a Protocol 28 regression. Maximum name-length
  boundaries are synthetic raw-XDR tests. There is no tested public or
  deployed P29/P30 binary, no host-acceptance proof, and no host-import
  registry or ABI verification; `WasmFeatures::all()` is not a host profile.
- The host citation in `INTERFACE_VERSION_DIAGNOSTIC` was updated from
  `soroban-env-host 28.0.2` to `30.0.1`; this updates the diagnostic citation
  only, does not change the offline rule or verdict, and is not proof of host
  acceptance.
- **Contract metadata aggregates all sections.** `meta.entries` now collects
  every `contractmetav0` section in module-section then entry order, so
  `cliver` and `source_repo` appear when present. Duplicate keys are
  preserved, never overwritten. If any section is empty or malformed, the
  whole metadata report is `undecodable` with no partial entries and the
  section position in the error. First-wins still applies to duplicate
  `contractspecv0` / `contractenvmetav0` sections.
- **Wasm index is not export identity.** The legacy `exports_added` /
  `exports_removed` lists now identify exports by name + external kind, so an
  index shift alone is no longer reported as added plus removed. Genuinely
  added/removed entries still display `idx=...`, and verdicts are unchanged.

## Limitations

- Very large WASM files are fully loaded into memory during inspection (no streaming).
- `contractspecv0`, `contractenvmetav0`, and `contractmetav0` are decoded; other Soroban custom sections are listed but not parsed.
- Custom-section classification is name-based only; payloads are never
  inspected, so a section named `name` is not guaranteed to be a valid name
  section.
- Code-body metrics are static counts from the encoded body; they do not
  reflect runtime behavior, gas costs, or execution complexity. In particular
  `cyclomatic_complexity` is a decision-point estimate (`1 + if + br_if +
  br_table`), not a control-flow-graph computation, and `basic_block_count` is
  syntactic rather than target-resolved.
- The direct call graph is static and call-site based: it does not model
  runtime dispatch, so `call_indirect` and `call_ref` targets are not resolved
  and `br_table` dispatch is not followed.
- Reachability roots are limited to the start function and exported functions.
  Functions reached only through runtime dispatch (`call_indirect`, `call_ref`),
  host invocation, or framework-specific entry points may appear in
  `unreachable_defined`. That field is not a dead-code or safe-to-remove
  judgement.
- The consolidated `summary` is purely additive and never reparses the module.
  Its function counts are derived from `imports`/`exports`/`code_body_metrics`;
  its body-local totals aggregate the per-function metrics. The optional
  `summary.structure`, `summary.reachability`, and
  `summary.analysis_finding_count` sub-objects are omitted when the source data
  they mirror is absent, so an unavailable value is never reported as a zero.
  `summary.instruction_family_totals` sums each body's `instruction_inventory`;
  family counts are exclusive and thus total to `total_operator_count`.
  `summary.has_contract_spec` mirrors `interface.has_contract_spec`.
  `analysis_finding_count` is only populated when the CLI `inspect` command
  attaches compatibility findings (the library-level `inspect` does not run them);
  the `ConsistencyReport` produced by a separate entry point is not summarized.
- Function signatures (`type_sig`) are rendered by the project's own
  stable ValType renderer (see above), not by wasmparser's `Debug` impl.
  Several other WASM values are still reported via wasmparser's `Debug`
  impl and are opaque strings that may change with upstream versions:
  global `value_type` (e.g. `I32`, `I64`), table `element_type` (e.g.
  `funcref`), element-segment `element_type` (e.g. `funcref`), and
  element-expression `heap_type` (e.g. `Func`). Note the last two differ:
  `element_type` is a `RefType` Debug string, while `heap_type` is a
  `HeapType` Debug string.
- The CLI binary performs purely local analysis and needs no network access.
  Two optional manual scripts do use the network:
  `scripts/validate_public_corpus.py` downloads the public release artifacts
  in the corpus manifest, and the full `scripts/run_upgrade_demo.py`
  downloads the Reflector release pair. Running the demo with `--local-only`
  runs only the controlled local scenarios, without downloading release
  artifacts. In the full demo, a download failure reports the Reflector pair
  as `NOT TESTED` and exits 2, while a size or SHA-256 mismatch refuses the
  unverified bytes and exits 3.
- A manifest-first public release corpus (P20/P22/P27/P28; no public
  P29/P30 claim) is documented in `tests/corpus/README.md`. Public binaries
  are not copied into the repository, and release artifacts are not
  automatically deployed binaries.
- A reproducible controlled upgrade demo (identical, additive, breaking, and
  unknown, plus the Reflector release pair) is documented in
  `examples/upgrade-compatibility/README.md`. It is not a deployment,
  production test, adoption claim, or full upgrade-safety verifier.
- Fixture provenance is documented in `tests/fixtures/README.md`. The committed
  UDT binaries were built from the original session's contract source, which is
  not embedded in the repo, so a rebuild is not guaranteed to be byte-identical
  (WASM layout varies with source and toolchain). Fixture integrity in CI is
  enforced by decode + size checks for the committed fixtures, and
  `tests/fixtures/protocol30.wasm` additionally gets a strict SHA-256 check
  (`sha256sum --check --strict`) against
  `b4fdfe790eb82447869c580996b7ae0aad5a0140ecc48b7bae7c23e66d7cfb24`.
  The older fixtures are not hash-pinned. That SHA-256 check verifies the
  committed Protocol 30 bytes have not changed; it does not prove that
  rebuilding the fixture is byte-identical, which has not been demonstrated.

## Contributing

1. Fork the repo and create a feature branch.
2. Add tests for any new parsing or reporting behavior.
3. Run `cargo fmt --check`, `cargo test --locked`, and `cargo clippy --all-targets --all-features -- -D warnings` before opening a PR.
4. Keep dependencies minimal — avoid pulling in heavy crates for small features.
5. Do not claim compatibility verdicts beyond the documented structural rules.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full contribution guide.

## License

MIT OR Apache-2.0
