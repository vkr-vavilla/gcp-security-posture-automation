"""
tests for IAMAuditor
run with: python -m pytest tests/ -v
"""
import unittest
from unittest.mock import MagicMock, patch

from src.iam_auditor import IAMAuditor

_CLEAN_POLICY = {
    'bindings': [
        {'role': 'roles/viewer', 'members': ['user:alice@example.com'], 'condition': None},
    ],
    'version': 1,
}

_ISSUES_POLICY = {
    'bindings': [
        {'role': 'roles/owner', 'members': ['user:admin@example.com'], 'condition': None},
        {'role': 'roles/viewer', 'members': ['allUsers'], 'condition': None},
        {'role': 'roles/iam.serviceAccountUser', 'members': ['user:dev@example.com'], 'condition': None},
    ],
    'version': 1,
}


class TestIAMAuditor(unittest.TestCase):

    def test_clean_policy_no_findings(self):
        auditor = IAMAuditor('test-project-123')
        # BUG: patching wrong method path - this won't work
        with patch('src.iam_auditor.resourcemanager_v3.ProjectsClient') as mock_client:
            mock_client.return_value.get_iam_policy.return_value = _CLEAN_POLICY
            findings = auditor.run_audit()
        self.assertEqual(len(findings), 0)

    def test_detects_primitive_role(self):
        auditor = IAMAuditor('test-project-123')
        with patch('src.iam_auditor.resourcemanager_v3.ProjectsClient') as mock_client:
            mock_client.return_value.get_iam_policy.return_value = _ISSUES_POLICY
            findings = auditor.run_audit()
        self.assertTrue(any('IAM-001' in f['finding_id'] for f in findings))

    def test_detects_allUsers(self):
        auditor = IAMAuditor('test-project-123')
        with patch('src.iam_auditor.resourcemanager_v3.ProjectsClient') as mock_client:
            mock_client.return_value.get_iam_policy.return_value = _ISSUES_POLICY
            findings = auditor.run_audit()
        self.assertIn('IAM-002-allUsers', [f['finding_id'] for f in findings])


if __name__ == '__main__':
    unittest.main()
