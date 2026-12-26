import io,json,unittest
from receipt_check import audit
from test_receipt_check import receipt

def run(expected,*rows):
    return audit(io.StringIO(''.join(json.dumps(x)+'\n' for x in rows)),expected=expected)

class CoverageTests(unittest.TestCase):
    def test_full_match(self):
        r=run(['alpha','beta'],receipt(),receipt('beta',status='uncertain'))
        self.assertEqual(r['coverage'],{'status':'MATCH','expected':2,'observed':2,'missing':0,'unexpected':0})
        self.assertEqual(r['accepted'],1)
    def test_empty_export_with_expected(self):
        r=run(['alpha']);self.assertEqual(r['coverage']['missing'],1);self.assertTrue(r['errors'])
    def test_omitted_task(self):
        r=run(['alpha','beta'],receipt());self.assertEqual(r['coverage']['missing'],1);self.assertEqual(r['accepted'],0)
    def test_wrong_id_same_count(self):
        r=run(['alpha'],receipt('beta'));self.assertEqual((r['coverage']['missing'],r['coverage']['unexpected']),(1,1))
        self.assertEqual(r['accepted'],0)
    def test_retry_counts_once(self):
        r=run(['alpha'],receipt(status='rejected'),receipt(attempt=2));self.assertEqual(r['coverage']['observed'],1);self.assertEqual(r['accepted'],1)
    def test_duplicate_expected_ids_invalid(self):
        r=run(['alpha','alpha'],receipt());self.assertTrue(r['errors']);self.assertEqual(r['coverage']['status'],'INVALID_EXPECTATIONS')
    def test_invalid_expected_id(self):
        self.assertEqual(run(['invalid id'])['coverage']['status'],'INVALID_EXPECTATIONS')
    def test_explicit_empty_expected(self):
        self.assertEqual(run([])['coverage']['status'],'MATCH')
        self.assertEqual(run([],receipt())['coverage']['unexpected'],1)
    def test_unknown_expectation_type_invalid(self):
        self.assertEqual(run('alpha',receipt())['coverage']['status'],'INVALID_EXPECTATIONS')
    def test_bad_ledger_never_claims_match(self):
        r=run(['alpha'],receipt(digest='bad'));self.assertEqual(r['coverage']['status'],'INVALID_LEDGER');self.assertEqual(r['accepted'],0)
    def test_default_unchanged(self):
        self.assertNotIn('coverage',audit(io.StringIO('')))

if __name__=='__main__':unittest.main()
