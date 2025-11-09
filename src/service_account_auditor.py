"""
Service Account Security Auditor
checks for risky SA configs (CIS 1.3, 1.4, 1.5)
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
            return []

        logger.info(f"Found {len(service_accounts)} SA(s) in {self.project_id}")

        for sa in service_accounts:
            self._check_user_managed_keys(sa)
            # TODO add default SA check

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
        """CIS 1.3 - user managed SA keys are risky"""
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
        self.findings.append({
            'finding_id': f"SA-001-{sa.unique_id[:8]}",
            'title': f'SA "{sa.email}" has {count} user-managed key(s)',
            'description': (
                f"'{sa.email}' has {count} user-managed key(s). These are JSON creds "
                f"that need manual rotation and can be leaked if not handled carefully."
            ),
            'severity': SEVERITY_HIGH if count > 1 else SEVERITY_MEDIUM,
            'resource': sa.name,
            'cis_control': 'CIS GCP 1.3',
            'nist_control': 'IA-5, SC-12',
            'remediation': (
                f"Delete user-managed keys for '{sa.email}'. "
                f"Use Workload Identity Federation for external workloads instead."
            ),
            'project': self.project_id,
        })
