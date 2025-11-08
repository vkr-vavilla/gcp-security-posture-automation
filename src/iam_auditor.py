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

SENSITIVE_ROLES = [
    'roles/iam.serviceAccountUser',
    'roles/iam.serviceAccountTokenCreator',
    'roles/iam.serviceAccountKeyAdmin',
]

OVERPERMISSIVE_ROLES = [
    'roles/owner',
    'roles/editor',
    'roles/iam.securityAdmin',
    'roles/resourcemanager.projectIamAdmin',
]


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
            logger.error(f"Could not get IAM policy for {self.project_id}: {e}")
            return []

        bindings = policy.get('bindings', [])
        self._check_primitive_roles(bindings)
        self._check_public_bindings(bindings)
        # still need to add sensitive role check and sprawl check

        logger.info(f"IAM audit done for {self.project_id}: {len(self.findings)} findings")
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
            # filter out service accounts, only flag human users
            human_members = [m for m in members if not m.startswith('serviceAccount:')]
            if human_members:
                self.findings.append({
                    'finding_id': f"IAM-001-{role.split('/')[-1]}",
                    'title': f"Primitive role '{role}' assigned to human users",
                    'description': (
                        f"The role '{role}' grants very broad permissions and violates "
                        f"least privilege. Affected: {', '.join(human_members)}"
                    ),
                    'severity': SEVERITY_HIGH,
                    'resource': f"projects/{self.project_id}",
                    'cis_control': 'CIS GCP 1.1',
                    'nist_control': 'AC-6',
                    'remediation': f"Replace '{role}' with specific predefined roles.",
                    'project': self.project_id,
                })

    def _check_public_bindings(self, bindings):
        for binding in bindings:
            members = binding.get('members', [])
            role = binding.get('role', '')
            if 'allUsers' in members:
                self.findings.append({
                    'finding_id': 'IAM-002-allUsers',
                    'title': "IAM binding grants access to 'allUsers' (public)",
                    'description': (
                        f"Role '{role}' is bound to 'allUsers' - anyone on the internet "
                        f"can access this resource without authentication."
                    ),
                    'severity': SEVERITY_HIGH,
                    'resource': f"projects/{self.project_id}",
                    'cis_control': 'CIS GCP 1.1',
                    'nist_control': 'AC-3, AC-17',
                    'remediation': "Remove 'allUsers' from all project IAM bindings.",
                    'project': self.project_id,
                })
            elif 'allAuthenticatedUsers' in members:
                self.findings.append({
                    'finding_id': 'IAM-003-allAuthenticatedUsers',
                    'title': "IAM binding grants access to 'allAuthenticatedUsers'",
                    'description': (
                        f"Role '{role}' is granted to 'allAuthenticatedUsers' - any Google "
                        f"account can access this, not just accounts in your org."
                    ),
                    'severity': SEVERITY_HIGH,
                    'resource': f"projects/{self.project_id}",
                    'cis_control': 'CIS GCP 1.1',
                    'nist_control': 'AC-3',
                    'remediation': "Replace allAuthenticatedUsers with specific user/group bindings.",
                    'project': self.project_id,
                })
