"""
IAM Policy Auditor
checks project IAM against CIS GCP benchmark
"""
import logging
from google.cloud import resourcemanager_v3
from google.api_core.exceptions import GoogleAPIError

from .cis_controls import SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW

logger = logging.getLogger(__name__)

PRIMITIVE_ROLES = ['roles/owner', 'roles/editor', 'roles/viewer']


class IAMAuditor:
    def __init__(self, project_id, scc_client=None):
        self.project_id = project_id
        self.scc_client = scc_client
        self.findings = []

    def run_audit(self):
        self.findings = []
        try:
            policy = self.get_project_iam_policy()
        except Exception as e:
            logger.error(f"Could not get IAM policy: {e}")
            return []

        bindings = policy.get('bindings', [])
        self._check_primitive_roles(bindings)
        # TODO add more checks

        return self.findings

    def get_project_iam_policy(self):
        client = resourcemanager_v3.ProjectsClient()
        request = resourcemanager_v3.GetIamPolicyRequest(
            resource=f"projects/{self.project_id}"
        )
        try:
            policy = client.get_iam_policy(request=request)
        except GoogleAPIError as e:
            logger.error(f"Resource Manager API error: {e}")
            raise

        bindings = []
        for b in policy.bindings:
            bindings.append({
                'role': b.role,
                'members': list(b.members),
                'condition': str(b.condition) if b.condition else None,
            })
        return {'bindings': bindings, 'version': policy.version}

    def _check_primitive_roles(self, bindings):
        for binding in bindings:
            role = binding.get('role', '')
            if role not in ('roles/owner', 'roles/editor'):
                continue
            members = binding.get('members', [])
            # TODO: filter out SAs - only care about users
            if members:
                self.findings.append({
                    'finding_id': f"IAM-001-{role.split('/')[-1]}",
                    'title': f"Primitive role '{role}' assigned",
                    'description': f"The role '{role}' is overly permissive. Members: {', '.join(members)}",
                    'severity': SEVERITY_HIGH,
                    'resource': f"projects/{self.project_id}",
                    'cis_control': 'CIS GCP 1.1',
                    'nist_control': 'AC-6',
                    'remediation': f"Replace '{role}' with granular predefined roles.",
                    'project': self.project_id,
                })
