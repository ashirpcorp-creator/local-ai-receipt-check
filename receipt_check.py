"""Read-only JSONL audit for bounded, independently reviewed task receipts."""
import argparse
import json
import re
import sys
import hashlib
import os
import stat
from pathlib import Path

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


MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_TOTAL_ARTIFACT_BYTES = 256 * 1024 * 1024
MAX_ARTIFACTS = 10_000
MAX_MANIFEST_BYTES = 1_000_000
_WINDOWS_RESERVED = {"CON","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10))}

def _link_or_reparse(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info,"st_file_attributes",0) & getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400))

def _relative_parts(value):
    if not isinstance(value,str) or not 0 < len(value) <= 512 or any(c in value for c in ("\\",":","\x00")):
        raise ValueError("Invalid relative path")
    parts=value.split("/")
    if any(p in ("",".","..") or p!=p.strip() or p.endswith(".") or p.split(".")[0].upper() in _WINDOWS_RESERVED for p in parts):
        raise ValueError("Invalid path segment")
    return parts

def _fingerprint(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)

def verify_artifacts(accepted, manifest, root):
    """Check exact accepted-ID coverage and hashes of explicit static local files."""
    summary={"status":"MISMATCH","expected":len(accepted),"verified":0}
    if not isinstance(manifest,dict) or len(manifest)>MAX_ARTIFACTS or set(manifest)!=set(accepted):
        return summary,["Artifact manifest must match latest accepted task IDs exactly"]
    seen_paths=set()
    checked=[]
    try:
        for task,path in manifest.items():
            parts=_relative_parts(path)
            key="/".join(parts).casefold()
            if key in seen_paths:
                raise ValueError("Duplicate artifact path")
            seen_paths.add(key)
            checked.append((task,parts))
        explicit=Path(root)
        if _link_or_reparse(explicit.lstat()):
            raise ValueError("Artifact root must be a regular directory")
        directory=explicit.resolve(strict=True)
        if not directory.is_dir():
            raise ValueError("Invalid artifact root")
    except (OSError,ValueError,TypeError,RuntimeError):
        return summary,["Invalid artifact manifest or root"]
    reserved_total=0
    seen_files=set()
    for task,parts in sorted(checked):
        try:
            candidate=directory
            for part in parts:
                candidate=candidate/part
                info=candidate.lstat()
                if _link_or_reparse(info):
                    raise ValueError("Artifact path crosses a link")
            if candidate.resolve(strict=True)!=candidate or not stat.S_ISREG(info.st_mode):
                raise ValueError("Artifact is not a regular file")
            if info.st_size>MAX_ARTIFACT_BYTES or reserved_total+info.st_size>MAX_TOTAL_ARTIFACT_BYTES:
                raise ValueError("Artifact size exceeds limits")
            identity=(info.st_dev,info.st_ino)
            if identity in seen_files:
                raise ValueError("Duplicate artifact identity")
            flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_NOFOLLOW",0)
            fd=os.open(candidate,flags)
            with os.fdopen(fd,"rb") as stream:
                opened=os.fstat(stream.fileno())
                if not stat.S_ISREG(opened.st_mode) or _fingerprint(opened)!=_fingerprint(info):
                    raise ValueError("Artifact changed before read")
                digest=hashlib.sha256()
                total=0
                while True:
                    block=stream.read(min(65536,MAX_ARTIFACT_BYTES-total+1,MAX_TOTAL_ARTIFACT_BYTES-reserved_total-total+1))
                    if not block:
                        break
                    total+=len(block)
                    if total>MAX_ARTIFACT_BYTES or reserved_total+total>MAX_TOTAL_ARTIFACT_BYTES:
                        raise ValueError("Artifact exceeded read limit")
                    digest.update(block)
                if (total!=info.st_size or _fingerprint(os.fstat(stream.fileno()))!=_fingerprint(info)
                    or candidate.resolve(strict=True)!=candidate or _fingerprint(candidate.lstat())!=_fingerprint(info)):
                    raise ValueError("Artifact changed during read")
            if digest.hexdigest()!=accepted[task].lower():
                raise ValueError("Digest mismatch")
            seen_files.add(identity)
            reserved_total+=total
            summary["verified"]+=1
        except (OSError,ValueError,TypeError,RuntimeError):
            return summary,[f"Artifact verification failed for task {task}"]
    summary["status"]="MATCH"
    return summary,[]

MAX_TELEMETRY_BYTES = 16_000_000
MAX_METRIC = 10**12

def measure(telemetry, attempts, accepted_count):
    """Summarize only complete per-attempt metrics; never replace missing with zero."""
    keys=set()
    sums={"duration_ms":0,"tokens":0}
    measured={k:0 for k in sums}
    invalid={"status":"INVALID_TELEMETRY"}
    if not isinstance(telemetry,list) or len(telemetry)>MAX_RECORDS:
        return invalid,["Invalid telemetry"]
    for row in telemetry:
        if not isinstance(row,dict) or set(row)!={"task_id","attempt",*sums}:
            return invalid,["Invalid telemetry record"]
        task,attempt=row["task_id"],row["attempt"]
        if not isinstance(task,str) or not TASK.fullmatch(task) or type(attempt) is not int:
            return invalid,["Invalid telemetry attempt identifier"]
        key=(task,attempt)
        if key in keys or key not in attempts:
            return invalid,["Duplicate or unrecognized telemetry attempt"]
        keys.add(key)
        for field in sums:
            value=row[field]
            if value is None:
                continue
            if type(value) is not int or not 0<=value<=MAX_METRIC:
                return invalid,["Invalid telemetry metric"]
            sums[field]+=value
            measured[field]+=1
    result={"status":"COMPLETE" if all(n==len(attempts) for n in measured.values()) else "PARTIAL"}
    for field in sums:
        complete=measured[field]==len(attempts)
        result[field]={"measured":measured[field],"expected":len(attempts),
                       "total":sums[field] if complete else None,
                       "per_accepted":sums[field]/accepted_count if complete and accepted_count else None}
    return result,[]

CALL_METRICS=("duration_ms","prompt_tokens","generation_tokens","prompt_eval_ms","generation_ms")
CALL_MODES=("live","replay","unknown")

def measure_calls(sidecar, attempts):
    """Count each declared live invocation once; do not infer missing work."""
    invalid={"status":"INVALID_CALL_TELEMETRY"}
    def fail():
        return invalid,["Invalid call telemetry inventory or mapping"]
    if not isinstance(sidecar,dict) or set(sidecar)!={"expected_call_ids","calls"}:
        return fail()
    expected,rows=sidecar["expected_call_ids"],sidecar["calls"]
    if (not isinstance(expected,list) or len(expected)>MAX_RECORDS
        or not all(isinstance(x,str) and TASK.fullmatch(x) for x in expected)
        or len(set(expected))!=len(expected)
        or not isinstance(rows,list) or len(rows)>MAX_RECORDS):
        return fail()
    expected_ids=set(expected)
    seen=set(); mapped=set()
    modes={mode:0 for mode in CALL_MODES}; sums=dict.fromkeys(CALL_METRICS,0)
    measured=dict.fromkeys(CALL_METRICS,0)
    for row in rows:
        if not isinstance(row,dict) or set(row)!={"call_id","mode","attempts",*CALL_METRICS}:
            return fail()
        id_,mode,refs=row["call_id"],row["mode"],row["attempts"]
        if (not isinstance(id_,str) or not TASK.fullmatch(id_) or id_ in seen
            or id_ not in expected_ids or not isinstance(mode,str) or mode not in CALL_MODES
            or not isinstance(refs,list) or len(refs)>MAX_RECORDS or (mode!="live" and refs)):
            return fail()
        seen.add(id_); modes[mode]+=1
        for ref in refs:
            if not isinstance(ref,dict) or set(ref)!={"task_id","attempt"}:
                return fail()
            task,attempt=ref["task_id"],ref["attempt"]
            if not isinstance(task,str) or not TASK.fullmatch(task) or type(attempt) is not int:
                return fail()
            key=(task,attempt)
            if key in mapped or key not in attempts:
                return fail()
            mapped.add(key)
        for field in CALL_METRICS:
            val=row[field]
            if val is None:
                continue
            if type(val) is not int or not 0<=val<=MAX_METRIC:
                return fail()
            if mode=="live":
                sums[field]+=val
                measured[field]+=1
    if seen!=expected_ids:
        return fail()
    live=modes["live"]; unmapped=len(attempts)-len(mapped)
    result={"status":"COMPLETE" if not (unmapped or modes["unknown"] or any(n!=live for n in measured.values())) else "PARTIAL",
            "live_calls":live,"replay_calls":modes["replay"],"unknown_calls":modes["unknown"],
            "mapped_attempts":len(mapped),"unmapped_attempts":unmapped}
    for field in CALL_METRICS:
        result[field]={"measured":measured[field],"expected":live,
                       "total":sums[field] if measured[field]==live else None}
    return result,[]

def audit(lines, *, expected=_UNSET, artifact_manifest=_UNSET, artifact_root=None, telemetry=_UNSET, call_telemetry=_UNSET):
    """Count latest status per task; an invalid ledger earns no acceptance credit."""
    last = {}
    errors = []
    attempts = 0
    attempt_keys=set() if telemetry is not _UNSET or call_telemetry is not _UNSET else None
    if telemetry is not _UNSET and call_telemetry is not _UNSET:
        errors.append("Telemetry modes are mutually exclusive")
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
            if prior is not None and (prior[:2] != (1,'rejected') or attempt != 2):
                raise ValueError('Duplicate attempt or unsafe retry')
            last[task] = (attempt,status,digest)
            attempts += 1
            if attempt_keys is not None: attempt_keys.add((task,attempt))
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
    artifact_result = None
    if artifact_manifest is not _UNSET or artifact_root is not None:
        if errors:
            artifact_result = {'status':'INVALID_LEDGER'}
        else:
            accepts = {k:v[2] for k,v in last.items() if v[1] == 'accepted'}
            artifact_result, artifact_errors = verify_artifacts(accepts, artifact_manifest, artifact_root)
            errors.extend(artifact_errors)
    telemetry_result=None
    if telemetry is not _UNSET:
        if errors:
            telemetry_result={'status':'INVALID_LEDGER'}
        else:
            telemetry_result,telemetry_errors=measure(telemetry,attempt_keys,sum(v[1]=='accepted' for v in last.values()))
            errors.extend(telemetry_errors)
    call_result=None
    if call_telemetry is not _UNSET:
        if errors:
            call_result={"status":"INVALID_LEDGER"}
        else:
            call_result,call_errors=measure_calls(call_telemetry,attempt_keys)
            errors.extend(call_errors)
    counts = {s:0 for s in sorted(STATUSES)}
    if not errors:
        for _, status, _digest in last.values():
            counts[status] += 1
    result={**counts,'attempts':attempts,'errors':errors}
    if telemetry_result is not None: result['telemetry']=telemetry_result
    if call_result is not None: result['call_telemetry']=call_result
    if coverage is not None: result['coverage']=coverage
    if artifact_result is not None: result['artifact_verification']=artifact_result
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ledger',help='UTF-8 JSON Lines file')
    parser.add_argument('--expected',help='Optional UTF-8 JSON array of expected task IDs')
    parser.add_argument('--artifact-root',help='Explicit trusted static artifact directory')
    parser.add_argument('--artifact-manifest',help='JSON object mapping latest accepted IDs to relative artifact files')
    parser.add_argument('--telemetry',help='Optional JSON array of separately measured per-attempt metrics')
    parser.add_argument('--call-telemetry',help='Optional JSON inventory of model calls and attempt references')
    args=parser.parse_args(argv)
    if args.telemetry is not None and args.call_telemetry is not None:
        parser.error('--telemetry and --call-telemetry are mutually exclusive')
    if bool(args.artifact_root) != bool(args.artifact_manifest):
        parser.error('--artifact-root and --artifact-manifest must be provided together')
    manifest = _UNSET
    if args.artifact_manifest is not None:
        try:
            with open(args.artifact_manifest,'rb') as f:
                raw=f.read(MAX_MANIFEST_BYTES+1)
            manifest=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique) if len(raw)<=MAX_MANIFEST_BYTES else None
        except (OSError,UnicodeError,ValueError,RecursionError):
            print('Cannot read valid artifact manifest',file=sys.stderr);return 2
    telemetry = _UNSET
    if args.telemetry is not None:
        try:
            with open(args.telemetry,'rb') as f:
                body=f.read(MAX_TELEMETRY_BYTES+1)
            telemetry=json.loads(body.decode('utf-8'),object_pairs_hook=_unique) if len(body)<=MAX_TELEMETRY_BYTES else None
        except (OSError,UnicodeError):
            print('Cannot read UTF-8 telemetry',file=sys.stderr);return 2
        except (ValueError,RecursionError):
            telemetry=None
    call_telemetry = _UNSET
    if args.call_telemetry is not None:
        try:
            with open(args.call_telemetry,'rb') as f:
                body=f.read(MAX_TELEMETRY_BYTES+1)
            call_telemetry=json.loads(body.decode('utf-8'),object_pairs_hook=_unique) if len(body)<=MAX_TELEMETRY_BYTES else None
        except (OSError,UnicodeError):
            print('Cannot read UTF-8 call telemetry',file=sys.stderr);return 2
        except (ValueError,RecursionError):
            call_telemetry=None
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
            result=audit(bounded_lines(),expected=expected,artifact_manifest=manifest,artifact_root=args.artifact_root,telemetry=telemetry,call_telemetry=call_telemetry)
    except (OSError, UnicodeError):
        print('Cannot read UTF-8 ledger',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True))
    return 1 if result['errors'] else 0


if __name__=='__main__':
    raise SystemExit(main())
