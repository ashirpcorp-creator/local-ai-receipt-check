import tempfile
from pathlib import Path
import subprocess
import sys
import json
import unittest
from receipt_check import audit

def receipt(task, attempt, status):
    return json.dumps({"task_id":task,"attempt":attempt,"status":status,"sha256":"a"*64})

def metric(task, attempt, duration_ms, tokens):
    return {"task_id":task,"attempt":attempt,"duration_ms":duration_ms,"tokens":tokens}

class TelemetryTests(unittest.TestCase):
    def setUp(self):
        self.lines=[receipt("a",1,"rejected"),receipt("a",2,"accepted"),receipt("b",1,"rejected")]
        self.rows=[metric("a",1,100,10),metric("a",2,200,20),metric("b",1,300,30)]
    def test_complete_includes_rejected_attempts(self):
        r=audit(self.lines,telemetry=self.rows)
        self.assertEqual(r["errors"],[])
        self.assertEqual(r["telemetry"]["duration_ms"],{"measured":3,"expected":3,"total":600,"per_accepted":600.0})
        self.assertEqual(r["telemetry"]["tokens"],{"measured":3,"expected":3,"total":60,"per_accepted":60.0})
    def test_missing_metric_does_not_become_zero(self):
        self.rows[1]["tokens"]=None
        r=audit(self.lines,telemetry=self.rows)
        self.assertEqual(r["accepted"],1)
        self.assertEqual(r["telemetry"]["tokens"],{"measured":2,"expected":3,"total":None,"per_accepted":None})
        self.assertEqual(r["telemetry"]["duration_ms"]["total"],600)
    def test_missing_attempt_is_partial(self):
        r=audit(self.lines,telemetry=self.rows[:2])
        self.assertEqual(r["telemetry"]["duration_ms"]["measured"],2)
        self.assertIsNone(r["telemetry"]["duration_ms"]["total"])
    def test_no_accepted_denominator(self):
        r=audit([receipt("b",1,"rejected")],telemetry=[metric("b",1,0,0)])
        self.assertEqual(r["telemetry"]["tokens"]["total"],0)
        self.assertIsNone(r["telemetry"]["tokens"]["per_accepted"])
    def test_bad_duplicate_or_orphan_fail(self):
        for rows in (self.rows+[self.rows[0]],self.rows+[metric("z",1,1,1)], [metric("a",True,1,1)], [metric("a",1,-1,2)], [metric("a",1,1,True)], [metric("a",1,1.0,2)]):
            with self.subTest(rows=rows):
                r=audit(self.lines,telemetry=rows)
                self.assertEqual(r["accepted"],0)
                self.assertTrue(r["errors"])
    def test_invalid_ledger_no_metric_credit(self):
        r=audit(["bad"],telemetry=[])
        self.assertEqual(r["telemetry"],{"status":"INVALID_LEDGER"})
    def test_empty_ledger_no_denominator(self):
        r=audit([],telemetry=[])
        self.assertEqual(r["telemetry"]["tokens"]["total"],0)
        self.assertIsNone(r["telemetry"]["tokens"]["per_accepted"])
    def test_missing_sidecar_preserves_contract(self):
        self.assertNotIn("telemetry",audit(self.lines))
    def test_cli_and_duplicate_json_key(self):
        with tempfile.TemporaryDirectory() as d:
            ledger=Path(d)/"r.jsonl";ledger.write_text("\n".join(self.lines),encoding="utf-8")
            side=Path(d)/"m.json";side.write_text(json.dumps(self.rows),encoding="utf-8")
            cmd=[sys.executable,str(Path(__file__).with_name("receipt_check.py")),str(ledger),"--telemetry",str(side)]
            p=subprocess.run(cmd,capture_output=True,text=True)
            self.assertEqual(p.returncode,0)
            self.assertEqual(json.loads(p.stdout)["telemetry"]["tokens"]["total"],60)
            side.write_text('[{"task_id":"a","attempt":1,"duration_ms":1,"tokens":2,"tokens":3}]',encoding="utf-8")
            p=subprocess.run(cmd,capture_output=True,text=True)
            self.assertEqual(p.returncode,1)
            self.assertEqual(json.loads(p.stdout)["telemetry"]["status"],"INVALID_TELEMETRY")
    def test_metric_bound(self):
        r=audit(self.lines,telemetry=[metric("a",1,10**12+1,0)])
        self.assertEqual(r["telemetry"]["status"],"INVALID_TELEMETRY")
