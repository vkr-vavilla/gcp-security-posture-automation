"""tests for ReportGenerator"""
import json, os, tempfile, unittest
from src.report_generator import ReportGenerator

_FINDINGS = [
    {'finding_id': 'IAM-001-owner', 'title': 'Primitive role assigned',
     'description': 'roles/owner granted to user:alice@example.com',
     'severity': 'HIGH', 'resource': 'projects/test-proj',
     'cis_control': 'CIS GCP 1.1', 'nist_control': 'AC-6',
     'remediation': 'Remove the owner role.', 'project': 'test-proj'},
    {'finding_id': 'GCS-003-my-bucket', 'title': 'Uniform access not enabled',
     'description': 'Bucket my-bucket allows per-object ACLs.',
     'severity': 'MEDIUM', 'resource': 'gs://my-bucket',
     'cis_control': 'CIS GCP 5.2', 'nist_control': 'AC-3',
     'remediation': 'gsutil uniformbucketlevelaccess set on gs://my-bucket', 'project': 'test-proj'},
    {'finding_id': 'GCS-006-my-bucket', 'title': 'No CMEK',
     'description': 'Using google-managed keys.',
     'severity': 'LOW', 'resource': 'gs://my-bucket',
     'cis_control': 'CIS GCP 5.4', 'nist_control': 'SC-12',
     'remediation': 'Set up CMEK.', 'project': 'test-proj'},
]


class TestReportGenerator(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.reporter = ReportGenerator(_FINDINGS, output_dir=self.tmp)

    def test_json_report_created(self):
        path = self.reporter.save_json_report()
        self.assertTrue(os.path.exists(path))
        data = json.load(open(path))
        self.assertEqual(data['summary']['total_findings'], 3)

    def test_sorted_by_severity(self):
        path = self.reporter.save_json_report()
        data = json.load(open(path))
        sevs = [f['severity'] for f in data['findings']]
        self.assertEqual(sevs, ['HIGH', 'MEDIUM', 'LOW'])

    def test_risk_score(self):
        path = self.reporter.save_json_report()
        data = json.load(open(path))
        # HIGH=5, MEDIUM=2, LOW=1 = 8
        self.assertEqual(data['summary']['risk_score'], 8)

    def test_text_report_created(self):
        path = self.reporter.save_text_report()
        self.assertTrue(os.path.exists(path))
        content = open(path).read()
        self.assertIn('GCP SECURITY POSTURE AUDIT REPORT', content)
        self.assertGreater(len(content), 200)

    def test_empty_findings(self):
        r = ReportGenerator([], output_dir=self.tmp)
        path = r.save_json_report()
        data = json.load(open(path))
        self.assertEqual(data['summary']['total_findings'], 0)
        self.assertEqual(data['summary']['risk_score'], 0)


if __name__ == '__main__':
    unittest.main()
