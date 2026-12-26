"""Read-only JSONL audit for bounded, independently reviewed task receipts."""
import argparse
import json
import re
import sys

MAX_LINE = 16_384
MAX_RECORDS = 100_000
MAX_EXPECTED_BYTES = 16_000_000
_UNSET = object()
TASK = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z')
SHA256 = re.compile(r'[a-fA-F0-9]{64}\Z')
FIELDS = {'task_id', 'attempt', 'status', 'sha256'}
STATUSES = {'accepted', 'rejected', 'uncertain'}


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key] = value
    return result


def audit(lines, *, expected=_UNSET):
    """Count latest status per task; an invalid ledger earns no acceptance credit."""
    last = {}
    errors = []
    attempts = 0
    for index, line in enumerate(lines, 1):
        if index > MAX_RECORDS:
            errors.append('Record limit exceeded')
            break
        if len(line) > MAX_LINE:
            errors.append(f'Line {index}: record too long')
            break
        if not line.strip():
            continue
        try:
            row = json.loads(line, object_pairs_hook=_unique)
            if not isinstance(row, dict) or set(row) != FIELDS:
                raise ValueError('Wrong record fields')
            task, attempt, status, digest = (row[k] for k in ('task_id','attempt','status','sha256'))
            if not isinstance(task, str) or not TASK.fullmatch(task):
                raise ValueError('Invalid task identifier')
            if type(attempt) is not int or attempt not in (1,2):
                raise ValueError('Invalid attempt number')
            if not isinstance(status, str) or status not in STATUSES:
                raise ValueError('Invalid status')
            if not isinstance(digest, str) or not SHA256.fullmatch(digest):
                raise ValueError('Invalid SHA-256 format')
            prior = last.get(task)
            if prior is None and attempt != 1:
                raise ValueError('Missing first attempt')
            if prior is not None and (prior != (1,'rejected') or attempt != 2):
                raise ValueError('Duplicate attempt or unsafe retry')
            last[task] = (attempt,status)
            attempts += 1
        except (ValueError, RecursionError):
            errors.append(f'Line {index}: invalid receipt')
    coverage = None
    if expected is not _UNSET:
        if errors:
            coverage = {'status':'INVALID_LEDGER'}
        elif (not isinstance(expected, (list, tuple, set, frozenset)) or
              len(expected) > MAX_RECORDS or
              not all(isinstance(x, str) and TASK.fullmatch(x) for x in expected) or
              len(set(expected)) != len(expected)):
            errors.append('Invalid expected task IDs')
            coverage = {'status':'INVALID_EXPECTATIONS'}
        else:
            expected_ids = set(expected)
            observed_ids = set(last)
            missing = len(expected_ids - observed_ids)
            unexpected = len(observed_ids - expected_ids)
            coverage = {'status':'MISMATCH' if missing or unexpected else 'MATCH',
                        'expected':len(expected_ids),'observed':len(observed_ids),
                        'missing':missing,'unexpected':unexpected}
            if missing or unexpected:
                errors.append('Expected task ID coverage mismatch')
    counts = {s:0 for s in sorted(STATUSES)}
    if not errors:
        for _, status in last.values():
            counts[status] += 1
    result={**counts,'attempts':attempts,'errors':errors}
    if coverage is not None: result['coverage']=coverage
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ledger',help='UTF-8 JSON Lines file')
    parser.add_argument('--expected',help='Optional UTF-8 JSON array of expected task IDs')
    args=parser.parse_args(argv)
    expected = _UNSET
    if args.expected is not None:
        try:
            with open(args.expected,'rb') as f:
                data=f.read(MAX_EXPECTED_BYTES+1)
            expected=json.loads(data.decode('utf-8')) if len(data)<=MAX_EXPECTED_BYTES else None
        except (OSError,UnicodeError):
            print('Cannot read expected IDs file',file=sys.stderr);return 2
        except (ValueError,RecursionError):
            expected=None
    try:
        with open(args.ledger,'r',encoding='utf-8') as stream:
            # readline limits avoid loading a huge malformed record into memory.
            def bounded_lines():
                while True:
                    line=stream.readline(MAX_LINE+1)
                    if not line:
                        break
                    yield line
                    if len(line)>MAX_LINE:
                        break
            result=audit(bounded_lines(),expected=expected)
    except (OSError, UnicodeError):
        print('Cannot read UTF-8 ledger',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True))
    return 1 if result['errors'] else 0


if __name__=='__main__':
    raise SystemExit(main())
