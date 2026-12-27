import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT=Path(__file__).with_name("receipt_check.py")
FIELDS=("duration_ms","prompt_tokens","generation_tokens","prompt_eval_ms","generation_ms")

def receipt(task, attempt, status):
    return {"task_id":task,"attempt":attempt,"status":status,"sha256":"a"*64}
def link(task, attempt=1):
    return {"task_id":task,"attempt":attempt}
def call(id,mode,attempts,**overrides):
    return {"call_id":id,"mode":mode,"attempts":attempts,**dict.fromkeys(FIELDS,10),**overrides}

class CallTelemetryTests(unittest.TestCase):
    def setUp(self):
        self.receipts=[receipt("a",1,"rejected"),receipt("a",2,"accepted"),receipt("b",1,"accepted")]
        self.rows=[call("run1","live",[link("a"),link("b")]),
                   call("run2","live",[link("a",2)]),
                   call("run3","live",[]),
                   call("rerun","replay",[]), call("unknown","unknown",[])]
    def run_cli(self, rows=None, expected=None, receipts=None, raw=None, other_flag=False):
        if rows is None: rows=self.rows
        if expected is None: expected=[r["call_id"] for r in self.rows]
        if receipts is None: receipts=self.receipts
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); ledger=root/"ledger.jsonl"; side=root/"calls.json"
            ledger.write_text("\n".join(json.dumps(r) for r in receipts),encoding="utf-8")
            side.write_text(raw if raw is not None else json.dumps({"expected_call_ids":expected,"calls":rows}),encoding="utf-8")
            cmd=[sys.executable,str(SCRIPT),str(ledger),"--call-telemetry",str(side)]
            if other_flag:
                extra=root/"telemetry.json";extra.write_text("[]",encoding="utf-8")
                cmd.extend(["--telemetry",str(extra)])
            p=subprocess.run(cmd,capture_output=True,text=True)
            return p, json.loads(p.stdout) if p.stdout else {}
    def assert_invalid(self,rows=None,expected=None,raw=None):
        p,r=self.run_cli(rows=rows,expected=expected,raw=raw)
        self.assertEqual(p.returncode,1,p.stderr)
        self.assertEqual(r["accepted"],0)
        self.assertEqual(r["call_telemetry"]["status"],"INVALID_CALL_TELEMETRY")
    def test_multi_decision_and_empty_call_count_once(self):
        p,r=self.run_cli()
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(r["accepted"],2)
        c=r["call_telemetry"]
        self.assertEqual(c["live_calls"],3)
        self.assertEqual(c["duration_ms"],{"measured":3,"expected":3,"total":30})
        self.assertEqual(c["mapped_attempts"],3)
        self.assertEqual(c["unmapped_attempts"],0)
    def test_non_live_counts_are_separate_and_excluded(self):
        p,r=self.run_cli()
        self.assertEqual(p.returncode,0,p.stderr)
        c=r["call_telemetry"]
        self.assertEqual((c["replay_calls"],c["unknown_calls"]), (1,1))
        self.assertEqual(c["prompt_tokens"]["total"],30)
        self.assertEqual(c["status"],"PARTIAL")
    def test_complete_when_inventory_classified_and_metrics_present(self):
        rows=self.rows[:-1]
        p,r=self.run_cli(rows, [x["call_id"] for x in rows])
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(r["call_telemetry"]["status"],"COMPLETE")
    def test_missing_metric_null_not_zero(self):
        rows=copy.deepcopy(self.rows);rows[0]["prompt_tokens"]=None
        p,r=self.run_cli(rows)
        self.assertEqual(p.returncode,0,p.stderr)
        c=r["call_telemetry"]
        self.assertEqual(c["status"],"PARTIAL")
        self.assertEqual(c["prompt_tokens"],{"measured":2,"expected":3,"total":None})
        self.assertEqual(c["generation_tokens"]["total"],30)
    def test_unmapped_attempt_not_inferred(self):
        rows=copy.deepcopy(self.rows);rows[0]["attempts"]=[link("a")]
        p,r=self.run_cli(rows)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(r["call_telemetry"]["unmapped_attempts"],1)
        self.assertEqual(r["call_telemetry"]["status"],"PARTIAL")
    def test_no_live_calls_has_zero_total_no_false_attempts(self):
        rows=[call("replay","replay",[])]
        p,r=self.run_cli(rows,["replay"])
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(r["call_telemetry"]["live_calls"],0)
        self.assertEqual(r["call_telemetry"]["duration_ms"]["total"],0)
        self.assertEqual(r["call_telemetry"]["unmapped_attempts"],3)
    def test_non_live_attempt_attribution_rejected(self):
        for idx in (3,4):
            rows=copy.deepcopy(self.rows);rows[idx]["attempts"]=[link("a")]
            self.assert_invalid(rows)
    def test_duplicate_id(self):
        self.assert_invalid(self.rows+[self.rows[0]])
    def test_missing_or_unexpected_call_id(self):
        self.assert_invalid(self.rows[1:])
        self.assert_invalid(self.rows+[call("extra","live",[])])
    def test_duplicate_or_malformed_expected_ids(self):
        ids=[row["call_id"] for row in self.rows]
        self.assert_invalid(expected=ids+[ids[0]])
        self.assert_invalid(expected=ids+["bad space"])
    def test_duplicate_attempt_attribution(self):
        rows=copy.deepcopy(self.rows);rows[2]["attempts"]=[link("a")]
        self.assert_invalid(rows)
        rows=copy.deepcopy(self.rows);rows[0]["attempts"].append(link("a"))
        self.assert_invalid(rows)
    def test_orphan_or_malformed_attempt_ref(self):
        for ref in (link("extra"),link("a",True),link("a",3),{"task_id":"a","attempt":1,"extra":0}):
            rows=copy.deepcopy(self.rows);rows[2]["attempts"]=[ref]
            self.assert_invalid(rows)
    def test_malformed_fields_modes_metrics(self):
        for key,val in (("mode","cached"),("prompt_tokens",True),("prompt_tokens",-1),
                        ("generation_ms",10**12+1),("duration_ms",1.0),("extra",0),
                        ("attempts","a"),("call_id","bad space")):
            rows=copy.deepcopy(self.rows);rows[0][key]=val
            self.assert_invalid(rows)
    def test_invalid_ledger_has_no_telemetry_credit(self):
        p,r=self.run_cli(receipts=[{"bad":1}])
        self.assertEqual(p.returncode,1,p.stderr)
        self.assertEqual(r["call_telemetry"],{"status":"INVALID_LEDGER"})
        self.assertEqual(r["accepted"],0)
    def test_duplicate_json_key(self):
        self.assert_invalid(raw='{"expected_call_ids":[],"calls":[],"calls":[]}')
    def test_overlapping_modes_rejected(self):
        p,r=self.run_cli(other_flag=True)
        self.assertEqual(p.returncode,2)
        self.assertIn("mutually exclusive",p.stderr)

if __name__=="__main__":
    unittest.main()
