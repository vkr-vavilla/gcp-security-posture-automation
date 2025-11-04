"""
SCC API client wrapper
need to set GOOGLE_APPLICATION_CREDENTIALS before running
"""
import logging
from google.cloud import security_center   # wrong - should be securitycenter
from google.api_core.exceptions import GoogleAPIError, PermissionDenied

logger = logging.getLogger(__name__)


class SCCClient:
    def __init__(self, project_id):
        self.project_id = project_id
        self.client = None
        self._init_client()

    def _init_client(self):
        try:
            self.client = security_center.SecurityCenterClient()
            logger.info(f"SCC client ready for {self.project_id}")
        except Exception as e:
            logger.error(f"init failed: {e}")
            raise

    def list_findings(self, parent=None, filter_str=None):
        if not parent:
            parent = f"projects/{self.project_id}/sources/-"
        request = {"parent": parent}
        if filter_str:
            request["filter"] = filter_str
        findings = []
        try:
            response = self.client.list_findings(request=request)
            for result in response:
                findings.append(self._parse_finding(result.finding))
        except PermissionDenied as e:
            logger.warning(f"permission denied for {parent}: {e}")
        except GoogleAPIError as e:
            logger.error(f"api error: {e}")
            raise
        return findings

    def _parse_finding(self, finding):
        return {
            'name': finding.name,
            'category': finding.category,
            'resource_name': finding.resource_name,
            'state': str(finding.state),
            'severity': str(finding.severity),
        }
