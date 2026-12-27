# Local AI Receipt Check

A dependency-free, read-only Python CLI for reconciling independently reviewed AI task receipts. Useful when tasks are processed in batches and retries should not inflate the count of successful tasks.

## Quick start

```sh
python --version   # Python 3.9 or later
python receipt_check.py examples/synthetic.jsonl
python -m unittest -v
```

**A structurally valid ledger is not necessarily complete.** Use the optional expected-ID file if you know the full task set.

The example is synthetic. It has three attempts covering two tasks, one accepted and one uncertain. The command prints JSON. Exit code 0 means the requested checks pass, 1 means invalid receipt data or a verification mismatch, and 2 means invalid arguments or the input could not be read.

## Receipt format

Each nonempty JSONL line has exactly four fields:

| Field | Meaning |
|---|---|
| `task_id` | Stable, non-secret ASCII task identifier (up to 128 characters) |
| `attempt` | Integer 1, or 2 after exactly one rejected attempt |
| `status` | `accepted`, `rejected`, or `uncertain` |
| `sha256` | 64-character hex digest supplied by the reviewing workflow |

A rejected first attempt can be retried once. An accepted or uncertain attempt cannot be followed by another attempt without reconciliation. A valid ledger counts each task once at its latest status; malformed ledgers earn **zero** acceptance credit. The command handles bounded lines and records, rejects duplicate keys, and does not print receipt content or mutate the ledger.

## Optional expected-task coverage

```sh
python receipt_check.py examples/synthetic.jsonl --expected examples/expected.json
```

The expected file is a JSON array of unique task IDs. The checker compares the exact set of observed task IDs, not just the total. Retries of one task count once. An omitted ID or an unexpected ID yields a coverage mismatch and exit 1; counts receive no acceptance credit. Only counts, not identifiers, appear in the coverage result. A match confirms that a receipt exists for every expected task and no extra tasks, **not** that all tasks were accepted or that an artifact was independently verified. Without `--expected`, structural-only behavior is unchanged.

## Optional artifact-byte verification (agent supervisor)

For a supervisor-managed agent wave, provide a trusted static artifact directory and a JSON object mapping **exactly** the latest accepted task IDs to explicit relative artifact filenames:

```sh
python receipt_check.py examples/artifact_receipts.jsonl --expected examples/artifact_expected.json --artifact-root examples/artifacts --artifact-manifest examples/artifact_manifest.json
```

This synthetic example verifies the byte digest of one file. Exit 0 with `artifact_verification.status = MATCH` means the listed accepted artifact bytes matched their receipt digests at check time. A mismatch, missing or extra manifest ID, unsafe path, duplicate file identity, unreadable or changed file, or size-limit violation fails closed: accepted credit is zero. Rejected and uncertain tasks require no artifact and must not be in this manifest. An accepted retry must match the **latest** digest, not its rejected first attempt.

Use both flags together. Relative paths use forward slashes; absolute paths, traversal, symlinks/reparse points and non-regular files are refused. Bounds: at most 10,000 artifacts, 16 MiB per file and 256 MiB total; manifest at most 1 MB. The tool does not enumerate unrelated paths, write artifacts, or print their contents. Task IDs in diagnostic errors are expected to be non-secret. Use only an explicitly authorized static directory, not a shared directory that untrusted processes can modify concurrently; these checks are not an OS sandbox.

[Agent Workplan](https://github.com/ashirpcorp-creator/agent-workplan) can generate exact expected task IDs for a proposed worker wave. The manager independently reviews actual outputs before marking accepted and chooses the artifact paths and hashes. Digest agreement proves byte agreement, not provenance, semantic correctness, authorization, or that a model actually produced an artifact.

## Optional efficiency telemetry

Provide a UTF-8 JSON array of measurements keyed to the exact task ID and attempt number:

```sh
python receipt_check.py examples/synthetic.jsonl --expected examples/expected.json --telemetry examples/synthetic-telemetry.json
```

Each row has exactly `task_id`, `attempt`, `duration_ms` and `tokens`. Nonnegative integer measurements up to 10^12 are accepted, or null for unknown. Totals and per-accepted averages cover **all** observed receipt attempts (including rejected/uncertain efforts) only if every required attempt has that measurement; otherwise that metric is null and its coverage counts are explicit. With zero accepted tasks the average is null, even if totals are complete. Duplicate or orphan rows and malformed numbers fail closed. A missing measurement is not a failed receipt.

Measurements must be independently recorded and non-overlapping; when a single model call generates several task receipts, do not duplicate the full call cost across them. If individual attribution is unavailable, use null and separate call-ledger metrics instead. A summed duration is work time, not elapsed wall time, and tokens are caller-defined (use the same measurement definition). These are not actual spend, proof of execution, or a performance benchmark; held admissions without receipts are out of scope.

## Optional call-level telemetry (one invocation, several decisions)

Do not add the same whole-call token and timing costs to each receipt. Use
a distinct, independently prepared call inventory when the source runtime
returns multiple decisions per invocation:

```sh
python receipt_check.py examples/call-receipts.jsonl --call-telemetry examples/call-telemetry.json
```

The sidecar is a JSON object with exactly `expected_call_ids` (an array of
unique non-secret IDs supplied by the supervisor from its separate call
inventory) and `calls` (the corresponding records). Each record contains:

| Field | Meaning |
|---|---|
| `call_id` | Stable non-secret identifier for the invocation |
| `mode` | `live`, `replay`, or `unknown` |
| `attempts` | Array of objects with exact `task_id` and integer `attempt` |
| `duration_ms` | Caller-recorded work duration |
| `prompt_tokens`, `generation_tokens` | Separate caller-defined token counts |
| `prompt_eval_ms`, `generation_ms` | Separate measured input and generation times |

Metrics are integers between zero and 10^12, or null when unavailable.
Call IDs must exactly cover the independent inventory. A live call may map
to zero, one, or several observed receipt attempts; a reference must exist
and occur at most once across calls. Non-live entries must not claim a new
attempt. Leave multi-invocation attribution or manual corrections unmapped;
this narrow checker does not apportion work across calls.

The synthetic demo contains three declared live calls (one with two
decisions, one retry, one without a receipt), plus one replay and one
unknown. Totals include each **declared live** call exactly once and never
include the replay or unknown entry. For each metric, report null unless
every declared live call has a value. Unmapped attempts, unknown modes,
or missing live measurements produce PARTIAL. COMPLETE refers only to
the supplied inventory and measurements, not actual invocation truth.
Duplicate IDs, missing/extra calls, invalid measurements, orphan or
duplicate attempt references, or non-live attribution fail closed.

Do not use this flag and `--telemetry` together. These represent different
accounting views of potentially overlapping effort. Summed work durations
are not parallel elapsed wall time; these figures are neither actual spend,
native model quality, nor proof of execution or provenance. Independent
source records and actual output review remain essential. This checker
never starts a model, retries work, installs software, or awards additional
task credit for a replay, empty call, or metric.

## Limits

This is a structural checker, not an evaluator, scheduler, security scanner, or proof of actual execution. By default it checks the digest's shape only; optional artifact verification checks bytes in an explicitly supplied directory, not semantic quality. The emitting system must independently verify task status and authorization before writing a receipt. It doesn't reconcile a late result for an uncertain attempt; keep such a result in a separately reviewed reconciliation record. It never starts a model, uses an API, or accesses credentials.

## Contributing

Open an issue with a reproducible synthetic example; never include private model prompts, secrets, or logs. Please add a regression test for behavior changes. See [CONTRIBUTING.md](CONTRIBUTING.md).

Released under MIT; see LICENSE.
