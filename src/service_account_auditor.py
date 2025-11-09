"""
Service Account Security Auditor
checks for risky SA configs

CIS 1.3 - only GCP-managed SA keys
CIS 1.4 - SA should not have admin roles (via SCC)
CIS 1.5 - avoid default Compute/App Engine SA
"""
import logging
from google.cloud import iam_admin_v1
from google.api_core.exceptions import GoogleAPIError

from .cis_controls import SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW

logger = logging.getLogger(__name__)

_DEFAULT_COMPUTE_SA_SUFFIX = "-compute@developer.gserviceaccount.com"
_DEFAULT_APP_ENGINE_SA_SUFFIX = "@appspot.gserviceaccount.com"


class ServiceAccountAuditor:
    def __init__(self, project_id, scc_client=None):
        self.project_id = project_id
        self.scc_client = scc_client
        self.findings = []
        self._iam_client = iam_admin_v1.IAMClient()

    def run_audit(self):
        self.findings = []
        service_accounts = self._list_service_accounts()
        if not service_accounts:
            logger.info(f"No SAs found in {self.project_id}")
            return []

        logger.info(f"Auditing {len(service_accounts)} SA(s) in {self.project_id}")

        for sa in service_accounts:
            self._check_user_managed_keys(sa)
            self._check_default_sa(sa)

        self._check_sa_admin_roles_via_scc()

        return self.findings

    def _list_service_accounts(self):
        try:
            request = iam_admin_v1.ListServiceAccountsRequest(
                name=f"projects/{self.project_id}"
            )
            response = self._iam_client.list_service_accounts(request=request)
            return list(response)
        except GoogleAPIError as e:
            logger.error(f"Failed to list SAs in {self.project_id}: {e}")
            return []

    def _check_user_managed_keys(self, sa):
        """CIS 1.3 - user managed keys need manual rotation, easy to leak"""
        try:
            request = iam_admin_v1.ListServiceAccountKeysRequest(
                name=sa.name,
                key_types=[iam_admin_v1.ListServiceAccountKeysRequest.KeyType.USER_MANAGED],
            )
            response = self._iam_client.list_service_account_keys(request=request)
            user_keys = list(response.keys)
        except GoogleAPIError as e:
            logger.warning(f"Could not list keys for {sa.email}: {e}")
            return

        if not user_keys:
            return

        count = len(user_keys)
        severity = SEVERITY_HIGH if count > 1 else SEVERITY_MEDIUM

        self.findings.append({
            'finding_id': f"SA-001-{sa.unique_id[:8]}",
            'title': f'SA "{sa.email}" has {count} user-managed key(s)',
            'description': (
                f"'{sa.email}' has {count} user-managed key(s). These are JSON creds "
                f"that need manual rotation and can be leaked if not handled carefully "
                f"(e.g. accidentally committed to git)."
            ),
            'severity': severity,
            'resource': sa.name,
            'cis_control': 'CIS GCP 1.3',
            'nist_control': 'IA-5, SC-12',
            'remediation': (
                f"Delete user-managed keys for '{sa.email}'. "
                f"Use Workload Identity Federation for external workloads."
            ),
            'project': self.project_id,
        })

    def _check_default_sa(self, sa):
        """CIS 1.5 - default Compute/App Engine SAs are overly permissive"""
        email = sa.email
        if email.endswith(_DEFAULT_COMPUTE_SA_SUFFIX):
            self.findings.append({
                'finding_id': 'SA-002-default-compute-sa',
                'title': 'Default Compute Engine service account in use',
                'description': (
                    f"Default Compute SA '{email}' exists. If VMs are using this SA "
                    f"with 'Allow full access to all Cloud APIs', it grants very broad access."
                ),
                'severity': SEVERITY_MEDIUM,
                'resource': sa.name,
                'cis_control': 'CIS GCP 1.5',
                'nist_control': 'AC-6, CM-7',
                'remediation': (
                    "Create a custom SA with only the required roles and assign it to VMs. "
                    "Disable the default SA if its not needed."
                ),
                'project': self.project_id,
            })
        elif email.endswith(_DEFAULT_APP_ENGINE_SA_SUFFIX):
            self.findings.append({
                'finding_id': 'SA-003-default-appengine-sa',
                'title': 'Default App Engine service account in use',
                'description': (
                    f"Default App Engine SA '{email}' has Editor role by default which "
                    f"is way too permissive."
                ),
                'severity': SEVERITY_MEDIUM,
                'resource': sa.name,
                'cis_control': 'CIS GCP 1.5',
                'nist_control': 'AC-6',
                'remediation': "Create a dedicated SA for your App Engine app with minimal roles.",
                'project': self.project_id,
            })

    def _check_sa_admin_roles_via_scc(self):
        """CIS 1.4 - SAs shouldnt have admin roles, check via SCC findings"""
        if not self.scc_client:
            return
        try:
            scc_findings = self.scc_client.list_findings(
                parent=f"projects/{self.project_id}/sources/-",
                filter_str='category="SERVICE_ACCOUNT_ROLES" AND state="ACTIVE"',
            )
            for f in scc_findings:
                self.findings.append({
                    'finding_id': f"SA-004-scc-{f.get('name', 'unknown')[-6:]}",
                    'title': 'SCC: Service account with privileged role detected',
                    'description': (
                        f"SCC flagged a privileged role assignment on SA. "
                        f"Resource: {f.get('resource_name', 'unknown')}"
                    ),
                    'severity': SEVERITY_HIGH,
                    'resource': f.get('resource_name', 'unknown'),
                    'cis_control': 'CIS GCP 1.4',
                    'nist_control': 'AC-6',
                    'remediation': "Remove admin-level roles from SA and replace with minimal predefined roles.",
                    'project': self.project_id,
                })
        except Exception as e:
            logger.debug(f"Couldnt pull SCC SA findings: {e}")
