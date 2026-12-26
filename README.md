# Local AI Receipt Check

A dependency-free, read-only Python CLI for reconciling independently reviewed AI task receipts. Useful when tasks are processed in batches and retries should not inflate the count of successful tasks.

## Quick start

```sh
python --version   # Python 3.9 or later
python receipt_check.py examples/synthetic.jsonl
python -m unittest -v
```

**A structurally valid ledger is not necessarily complete.** Use the optional expected-ID file if you know the full task set.

The example is synthetic. It has three attempts covering two tasks, one accepted and one uncertain. The command prints JSON. Exit code 0 means a structurally valid ledger, 1 means invalid receipt data, and 2 means the input could not be read.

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

## Limits

This is a structural checker, not an evaluator, scheduler, security scanner, or proof of actual execution. It checks the digest's shape, not the referenced artifact bytes. The emitting system must independently verify artifacts and status before writing a receipt. It doesn't reconcile a late result for an uncertain attempt; keep such a result in a separately reviewed reconciliation record. It never starts a model, uses an API, or accesses credentials.

## Contributing

Open an issue with a reproducible synthetic example; never include private model prompts, secrets, or logs. Please add a regression test for behavior changes. See [CONTRIBUTING.md](CONTRIBUTING.md).

Released under MIT; see LICENSE.
