"""
SCC API client wrapper.

need to set GOOGLE_APPLICATION_CREDENTIALS env var or run on GCE
with the right service account
"""
import logging
from google.cloud import securitycenter
from google.api_core.exceptions import GoogleAPIError, PermissionDenied

logger = logging.getLogger(__name__)


class SCCClient:
    """Wrapper around the GCP Security Command Center v1 API."""

    def __init__(self, project_id):
        self.project_id = project_id
        self.client = None
        self._init_client()

    def _init_client(self):
        try:
            self.client = securitycenter.SecurityCenterClient()
            logger.info(f"SCC client initialized for project: {self.project_id}")
        except Exception as e:
            logger.error(f"Failed to init SCC client: {e}")
            raise

    def list_findings(self, parent=None, filter_str=None):
        """
        List findings for the project.
        parent defaults to all sources if not specified.
        """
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
            logger.warning(f"Permission denied listing findings for {parent}: {e}")
        except GoogleAPIError as e:
            logger.error(f"SCC API error: {e}")
            raise

        return findings

    def _parse_finding(self, finding):
        return {
            'name': finding.name,
            'category': finding.category,
            'resource_name': finding.resource_name,
            'state': str(finding.state),
            'severity': str(finding.severity),
            'event_time': str(finding.event_time),
            'source_properties': dict(finding.source_properties),
        }
