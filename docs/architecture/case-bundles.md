# Case Bundles & Evidence Ledger

`--export-bundle` writes a self-contained case folder under `reports/osint-d2/` containing the structured report, an evidence ledger, the agent tool trace (when available), and a SHA-256 manifest. It is available on `scan`, `scan-email`, `hunt`, and `agent`.

```
reports/osint-d2/<target>_<id>/
  <target>.json             # PersonEntity export (profiles + optional AI analysis)
  <target>_evidence.json    # osint-d2.evidence-ledger.v1
  <target>_trace.jsonl      # one JSON record per agent tool step
  <target>_manifest.json    # osint-d2.case-bundle.v1 with file sizes and SHA-256
```

The bundle is written by `src/adapters/case_bundle.py`; the ledger is built by `src/adapters/evidence_ledger.py`.

## Evidence ledger

Each profile observation becomes one deterministic record with:

| Field | Meaning |
|-------|---------|
| `evidence_id` | Stable `ev_` + hash of platform, identifier, and source URL |
| `kind` | `profile_lookup` |
| `platform`, `identifier`, `source_url` | Where the observation came from |
| `exists` | Whether the source reported an account/profile |
| `scan_status`, `scan_status_label` | Operational state: `OBS`, `ABS`, `ERR`, `LIM`, or `UNV` |
| `attribution_status`, `attribution_label` | Epistemic tier: `ANC`, `COR`, `REV`, `DISC`, or `N/A` |
| `identity_status` | Source metadata value when supplied (for example `anchored`) |
| `needs_attribution_review` | True for observed profiles still at the `REV` tier |
| `lookup_limited` | True when the lookup was unverified, limited, or errored |
| `captured_at`, `source_timestamp` | Ledger generation time and source-supplied time, if any |
| `snapshot_sha256` | SHA-256 of the canonical exported record (profile fields + metadata) |
| `details` | Selected provenance fields (name, trust reasons, derived_from, errors, and similar) |

The ledger also includes `summary` counts, `review_queue` entries for `REV` profiles, unique `sources`, and `limitations`.

`needs_attribution_review` is a queue for human review, not a rejection. A candidate profile can still be useful intelligence after corroboration.

## Integrity manifest and verification

`<target>_manifest.json` lists each exported file with its byte size and SHA-256 digest and records summary counts. Check a bundle with:

```bash
osint-d2 scan johndoe --export-bundle
osint-d2 verify-bundle reports/osint-d2/<case>/johndoe_manifest.json
```

`verify-bundle` reports success when every listed file exists and matches its recorded size and digest. It fails on a missing file, size mismatch, or digest mismatch.

### What the hashes prove

- **Manifest digests** prove that the listed files have not changed since the manifest was written.
- **`snapshot_sha256`** covers the exported evidence record (profile fields and metadata). It does not hash the remote page body.
- **Trace `result_sha256`** covers the tool result string retained by the agent, not the raw HTTP response or hidden model reasoning.

The manifest and ledger are local files under `reports/`. Anyone who can write to the folder can alter both files, so these hashes are an integrity check relative to the exported snapshot, not an independent chain-of-custody service.

## Trace

For `agent` runs, `<target>_trace.jsonl` records each step that called a tool:

- `sequence` (1-based order in the bundle)
- `step_number` (agent step number)
- `tool_name`, `tool_args`
- `result_chars`, `result_sha256`
- `result` (the retained tool result string)

Reasoning-only steps without a tool call are not written to the trace. Hidden model reasoning, raw provider responses, and remote request logs are not included.

## Design basis

The bundle format was shaped by capabilities observed on public vendor pages and in the OpenPlanter source repository on 2026-12-22. Vendor claims are marketing descriptions, not independent validation.

| Observed capability | Where observed | Implemented in OSINT-D2 |
|---------------------|----------------|-------------------------|
| Inspect plans, reasoning paths, and source provenance before acting on conclusions; fully cited output | Babel Street Insights Investigator and Babel Street Insights pages | Per-profile source URL, timestamps, provenance details, and review queue; agent tool trace; citation validation already present in agent reports. Hidden model reasoning is not exported |
| Expanded identity discovery from thin identifiers with discovery sources, supporting records, and warnings that an account match is not proof of ownership | Babel Street Expanded Identity Discovery | Existing username/email/phone pivots plus per-record discovery source, details, and explicit `REV` review queue. OSINT-D2 does not check hundreds of applications |
| Court-ready documentation with supporting details, metadata, and hash data; confidence scores on returned data | Skopenow Workbench | Case folder with evidence ledger, snapshot hashes, integrity manifest, and attribution tier labels. No vendor-grade identity-confidence score is invented; tiers remain evidence labels |
| Every search action logged for transparency and repeatability | Skopenow Rabbit | `trace.jsonl` records agent tool calls, arguments, and result digests. Local files are not tamper-evident |
| Session replay logs and exported artifacts | OpenPlanter source repository | JSONL tool trace, deterministic export with fixed timestamps, and manifest digests. Nested replay logs and delta encoding are not implemented |
| Link analysis and network visualizations; ongoing monitoring and event alerts | Skopenow Link Analysis and Home; Babel Street Identity Risk Intelligence | Link/graph exports already exist separately (`--export-canvas`, `--export-html-graph`); monitoring, watchlists, and alerting are not part of this change |

## Scope limits

- The ledger records what OSINT-D2 observed; it does not independently verify the source or the identity claim.
- Attribution labels are evidence tiers, not probabilities of identity.
- The source timestamp is only present when a scanner or source supplied one; otherwise `captured_at` is the export time.
- Hash checks detect changes to exported files; they do not prove the original collection was complete or lawful.
- Trace entries include only tool calls retained by the agent; failed calls before a step is recorded and internal model reasoning are out of scope.
