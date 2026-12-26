import hashlib
import io
import json
import unittest
from receipt_check import audit

H = hashlib.sha256(b'example').hexdigest()

def run(*records):
    return audit(io.StringIO(''.join(json.dumps(x)+'\n' for x in records)))

def receipt(task='alpha',attempt=1,status='accepted',digest=H):
    return dict(task_id=task, attempt=attempt, status=status, sha256=digest)

class AuditTests(unittest.TestCase):
    def test_valid_distinct_tasks(self):
        self.assertEqual(run(receipt(),receipt('beta'))['accepted'],2)
    def test_retry_counts_task_once(self):
        r=run(receipt(status='rejected'),receipt(attempt=2))
        self.assertEqual((r['accepted'],r['attempts'],r['rejected']), (1,2,0))
    def test_duplicate_attempt_rejected(self):
        self.assertTrue(run(receipt(),receipt())['errors'])
    def test_retry_after_accepted_rejected(self):
        self.assertTrue(run(receipt(),receipt(attempt=2))['errors'])
    def test_missing_prior_attempt(self):
        self.assertTrue(run(receipt(attempt=2))['errors'])
    def test_bad_sha(self):
        self.assertTrue(run(receipt(digest='f'*63))['errors'])
    def test_unverified_not_counted(self):
        r=run(receipt(status='uncertain'),receipt('beta',status='rejected'))
        self.assertEqual((r['accepted'],r['uncertain'],r['rejected']),(0,1,1))
    def test_bool_attempt_is_invalid(self):
        self.assertTrue(run(receipt(attempt=True))['errors'])
    def test_unknown_fields_are_rejected(self):
        d=receipt();d['extra']='bad';self.assertTrue(run(d)['errors'])
    def test_duplicate_json_key(self):
        self.assertTrue(audit(io.StringIO('{"task_id":"a","task_id":"b"}\n'))['errors'])
    def test_malformed_json(self):
        self.assertTrue(audit(io.StringIO('{oops\n'))['errors'])
    def test_empty_id(self):
        self.assertTrue(run(receipt(task=' '))['errors'])
    def test_uncertain_must_not_retry(self):
        self.assertTrue(run(receipt(status='uncertain'),receipt(attempt=2))['errors'])
    def test_two_rejections_are_terminal(self):
        r=run(receipt(status='rejected'),receipt(attempt=2,status='rejected'))
        self.assertEqual((r['accepted'],r['rejected'],r['attempts']),(0,1,2))
    def test_invalid_log_never_credits_any_task(self):
        self.assertEqual(run(receipt(),receipt(task='bad',digest='oops'))['accepted'],0)

if __name__=='__main__': unittest.main()
