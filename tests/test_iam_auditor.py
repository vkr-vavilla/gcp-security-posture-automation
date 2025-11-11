"""
tests for IAMAuditor
run with: python -m pytest tests/ -v
"""
import unittest
from unittest.mock import MagicMock

from src.iam_auditor import IAMAuditor

_CLEAN_POLICY = {
    'bindings': [
        {'role': 'roles/viewer', 'members': ['user:alice@example.com'], 'condition': None},
        {'role': 'roles/storage.objectViewer',
         'members': ['serviceAccount:app@my-proj.iam.gserviceaccount.com'], 'condition': None},
    ],
    'version': 1,
}

_ISSUES_POLICY = {
    'bindings': [
        {'role': 'roles/owner', 'members': ['user:admin@example.com', 'user:dev@example.com'], 'condition': None},
        {'role': 'roles/viewer', 'members': ['allUsers'], 'condition': None},
        {'role': 'roles/iam.serviceAccountUser', 'members': ['user:dev@example.com'], 'condition': None},
    ],
    'version': 1,
}


class TestIAMAuditor(unittest.TestCase):

    def _make_auditor(self, policy):
        auditor = IAMAuditor(project_id='test-project-123')
        auditor.get_project_iam_policy = MagicMock(return_value=policy)
        return auditor

    def test_clean_policy_no_findings(self):
        findings = self._make_auditor(_CLEAN_POLICY).run_audit()
        self.assertEqual(len(findings), 0)

    def test_detects_primitive_role_on_human(self):
        findings = self._make_auditor(_ISSUES_POLICY).run_audit()
        ids = [f['finding_id'] for f in findings]
        self.assertTrue(any('IAM-001' in fid for fid in ids))

    def test_detects_allUsers(self):
        findings = self._make_auditor(_ISSUES_POLICY).run_audit()
        self.assertIn('IAM-002-allUsers', [f['finding_id'] for f in findings])

    def test_detects_sa_user_on_human(self):
        findings = self._make_auditor(_ISSUES_POLICY).run_audit()
        self.assertTrue(any('serviceAccountUser' in f['title'] for f in findings))

    def test_all_findings_have_required_fields(self):
        required = {'finding_id', 'title', 'description', 'severity',
                    'resource', 'cis_control', 'remediation', 'project'}
        findings = self._make_auditor(_ISSUES_POLICY).run_audit()
        for f in findings:
            self.assertEqual(required - set(f.keys()), set())

    def test_api_failure_returns_empty(self):
        auditor = IAMAuditor(project_id='test-project-123')
        auditor.get_project_iam_policy = MagicMock(side_effect=Exception("API error"))
        self.assertEqual(auditor.run_audit(), [])

    def test_primitive_role_on_sa_not_flagged(self):
        policy = {'bindings': [
            {'role': 'roles/owner',
             'members': ['serviceAccount:terraform@proj.iam.gserviceaccount.com'],
             'condition': None}
        ], 'version': 1}
        findings = self._make_auditor(policy).run_audit()
        self.assertEqual([f for f in findings if 'IAM-001' in f['finding_id']], [])


if __name__ == '__main__':
    unittest.main()
