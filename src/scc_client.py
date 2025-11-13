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
        # default to all sources for the project
        if not parent:
            parent = f"projects/{self.project_id}/sources/-"

        req = {"parent": parent}
        if filter_str:
            req["filter"] = filter_str

        results = []
        try:
            resp = self.client.list_findings(request=req)
            for r in resp:
                results.append(self._parse_finding(r.finding))
        except PermissionDenied as e:
            logger.warning(f"Permission denied for {parent}: {e}")
        except GoogleAPIError as e:
            logger.error(f"SCC API error: {e}")
            raise

        return results

    def _parse_finding(self, finding):
        # skipping source_properties for now, it's a nested mess
        return {
            'name': finding.name,
            'category': finding.category,
            'resource_name': finding.resource_name,
            'state': str(finding.state),
            'severity': str(finding.severity),
            'event_time': str(finding.event_time),
        }
