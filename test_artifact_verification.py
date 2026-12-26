import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import receipt_check as rc

def row(id="a",status="accepted",attempt=1,digest=None):
    return json.dumps({"task_id":id,"attempt":attempt,"status":status,
                       "sha256":digest or hashlib.sha256(b"hello").hexdigest()})

class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)/"artifacts"
        self.root.mkdir()
        (self.root/"a.txt").write_bytes(b"hello")
        self.addCleanup(self.temp.cleanup)
    def check(self,rows=None,manifest=None,root=None,**kwargs):
        return rc.audit(rows if rows is not None else [row()],
                        artifact_manifest=manifest if manifest is not None else {"a":"a.txt"},
                        artifact_root=root if root is not None else self.root,**kwargs)
    def test_verified(self):
        r=self.check()
        self.assertEqual(r["artifact_verification"]["status"],"MATCH")
        self.assertEqual(r["artifact_verification"]["verified"],1)
        self.assertEqual(r["accepted"],1)
    def test_mismatch(self):
        r=self.check([row(digest="0"*64)])
        self.assertTrue(r["errors"]);self.assertEqual(r["accepted"],0)
        self.assertEqual(r["artifact_verification"]["status"],"MISMATCH")
    def test_missing_file(self):
        r=self.check(manifest={"a":"missing.txt"})
        self.assertTrue(r["errors"]);self.assertEqual(r["accepted"],0)
    def test_missing_manifest_id(self):
        r=self.check(manifest={})
        self.assertTrue(r["errors"]);self.assertEqual(r["accepted"],0)
    def test_extra_manifest_id(self):
        r=self.check(manifest={"a":"a.txt","b":"b.txt"})
        self.assertTrue(r["errors"]);self.assertEqual(r["accepted"],0)
    def test_rejected_not_required(self):
        r=self.check([row("a","rejected")],{})
        self.assertEqual(r["artifact_verification"]["status"],"MATCH")
        self.assertEqual(r["rejected"],1)
    def test_retry_verifies_latest(self):
        r=self.check([row("a","rejected",1,"0"*64),row("a","accepted",2)])
        self.assertEqual(r["accepted"],1)
    def test_invalid_ledger_skips_artifact(self):
        with patch.object(rc,"verify_artifacts",side_effect=AssertionError("should not read")):
            r=self.check([row(),row()])
        self.assertEqual(r["artifact_verification"]["status"],"INVALID_LEDGER")
    def test_expected_mismatch_skips_artifact(self):
        with patch.object(rc,"verify_artifacts",side_effect=AssertionError("should not read")):
            r=self.check(expected=["b"])
        self.assertEqual(r["artifact_verification"]["status"],"INVALID_LEDGER")
    def test_traversal_absolute_backslash(self):
        outside=Path(self.temp.name)/"outside.txt";outside.write_bytes(b"hello")
        for p in ("../outside.txt",str(outside),r"..\outside.txt","a.txt/../a.txt","./a.txt","x//a.txt"):
            with self.subTest(p=p):
                r=self.check(manifest={"a":p});self.assertTrue(r["errors"]);self.assertEqual(r["accepted"],0)
    def test_symlink(self):
        target=Path(self.temp.name)/"outside.txt";target.write_bytes(b"hello")
        link=self.root/"link.txt"
        try: link.symlink_to(target)
        except (OSError,NotImplementedError): self.skipTest("Symlink unavailable")
        r=self.check(manifest={"a":"link.txt"});self.assertTrue(r["errors"])
    def test_parent_symlink(self):
        target=Path(self.temp.name)/"outside";target.mkdir();(target/"a.txt").write_bytes(b"hello")
        try: (self.root/"link").symlink_to(target,target_is_directory=True)
        except (OSError,NotImplementedError): self.skipTest("Symlink unavailable")
        self.assertTrue(self.check(manifest={"a":"link/a.txt"})["errors"])
    def test_duplicate_path(self):
        r=self.check([row("a"),row("b")],{"a":"a.txt","b":"a.txt"})
        self.assertTrue(r["errors"]);self.assertEqual(r["accepted"],0)
    def test_hardlink_duplicate(self):
        try: os.link(self.root/"a.txt",self.root/"b.txt")
        except (OSError,NotImplementedError): self.skipTest("Hardlink unavailable")
        self.assertTrue(self.check([row("a"),row("b")],{"a":"a.txt","b":"b.txt"})["errors"])
    def test_nonregular(self):
        (self.root/"folder").mkdir()
        self.assertTrue(self.check(manifest={"a":"folder"})["errors"])
    def test_fifo(self):
        if not hasattr(os,"mkfifo"): self.skipTest("FIFO unavailable")
        os.mkfifo(self.root/"pipe")
        self.assertTrue(self.check(manifest={"a":"pipe"})["errors"])
    def test_max_size(self):
        with patch.object(rc,"MAX_ARTIFACT_BYTES",4):
            self.assertTrue(self.check()["errors"])
    def test_total_size(self):
        (self.root/"b.txt").write_bytes(b"hello")
        with patch.object(rc,"MAX_TOTAL_ARTIFACT_BYTES",9):
            self.assertTrue(self.check([row("a"),row("b")],{"a":"a.txt","b":"b.txt"})["errors"])
    def test_cli(self):
        p=Path(self.temp.name)
        ledger=p/"ledger.jsonl";ledger.write_text(row()+"\n")
        manifest=p/"manifest.json";manifest.write_text('{"a":"a.txt"}')
        command=[sys.executable,str(Path(__file__).with_name("receipt_check.py")),str(ledger),"--artifact-root",str(self.root),"--artifact-manifest",str(manifest)]
        r=subprocess.run(command,capture_output=True,text=True)
        self.assertEqual(r.returncode,0);self.assertEqual(json.loads(r.stdout)["artifact_verification"]["status"],"MATCH")
        manifest.write_text('{"a":"a.txt","a":"a.txt"}')
        r=subprocess.run(command,capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)
    def test_cli_requires_pair(self):
        p=Path(self.temp.name)/"ledger.jsonl";p.write_text(row()+"\n")
        r=subprocess.run([sys.executable,str(Path(__file__).with_name("receipt_check.py")),str(p),"--artifact-root",str(self.root)],capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)
if __name__=="__main__":
    unittest.main()
