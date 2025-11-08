"""
Cloud Storage Security Auditor - checks buckets for CIS misconfigs
CIS 5.1, 5.2, 5.3
"""
import logging
from google.cloud import storage
from google.api_core.exceptions import GoogleAPIError, Forbidden

from .cis_controls import SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW

logger = logging.getLogger(__name__)


class StorageAuditor:
    def __init__(self, project_id):
        self.project_id = project_id
        self.client = storage.Client(project=project_id)
        self.findings = []

    def run_audit(self):
        self.findings = []
        try:
            buckets = list(self.client.list_buckets())
        except Forbidden as e:
            logger.warning(f"No permission to list buckets in {self.project_id}: {e}")
            return []
        except GoogleAPIError as e:
            logger.error(f"Error listing buckets: {e}")
            return []

        logger.info(f"Found {len(buckets)} buckets in {self.project_id}")

        for bucket in buckets:
            self._check_public_access(bucket)
            self._check_uniform_access(bucket)
            self._check_logging(bucket)

        return self.findings

    def _check_public_access(self, bucket):
        try:
            policy = bucket.get_iam_policy(requested_policy_version=3)
        except Exception as e:
            logger.warning(f"Could not get IAM policy for bucket {bucket.name}: {e}")
            return

        for binding in policy.bindings:
            members = binding.get('members', set())
            role = binding.get('role', '')
            if 'allUsers' in members:
                self.findings.append({
                    'finding_id': f"GCS-001-{bucket.name}",
                    'title': f'Bucket "{bucket.name}" is publicly accessible (allUsers)',
                    'description': (
                        f"Role '{role}' is granted to 'allUsers' on '{bucket.name}'. "
                        f"Anyone on the internet can access it without logging in."
                    ),
                    'severity': SEVERITY_HIGH,
                    'resource': f"gs://{bucket.name}",
                    'cis_control': 'CIS GCP 5.1',
                    'nist_control': 'AC-3, SC-7',
                    'remediation': f"gsutil iam ch -d allUsers gs://{bucket.name}",
                    'project': self.project_id,
                })
                break
            elif 'allAuthenticatedUsers' in members:
                self.findings.append({
                    'finding_id': f"GCS-002-{bucket.name}",
                    'title': f'Bucket "{bucket.name}" accessible to all authenticated Google users',
                    'description': (
                        f"'{role}' is granted to 'allAuthenticatedUsers' on '{bucket.name}'. "
                        f"Any Google account worldwide can access this."
                    ),
                    'severity': SEVERITY_HIGH,
                    'resource': f"gs://{bucket.name}",
                    'cis_control': 'CIS GCP 5.1',
                    'nist_control': 'AC-3',
                    'remediation': f"gsutil iam ch -d allAuthenticatedUsers gs://{bucket.name}",
                    'project': self.project_id,
                })
                break

    def _check_uniform_access(self, bucket):
        bucket.reload()
        if not bucket.iam_configuration.uniform_bucket_level_access_enabled:
            self.findings.append({
                'finding_id': f"GCS-003-{bucket.name}",
                'title': f'Uniform bucket-level access not enabled on "{bucket.name}"',
                'description': (
                    f"Bucket '{bucket.name}' allows per-object ACLs which can silently "
                    f"override bucket IAM policies."
                ),
                'severity': SEVERITY_MEDIUM,
                'resource': f"gs://{bucket.name}",
                'cis_control': 'CIS GCP 5.2',
                'nist_control': 'AC-3, AU-9',
                'remediation': f"gsutil uniformbucketlevelaccess set on gs://{bucket.name}",
                'project': self.project_id,
            })

    def _check_logging(self, bucket):
        bucket.reload()
        # BUG: this is inverted - should be `if not bucket.logging`
        if bucket.logging:
            self.findings.append({
                'finding_id': f"GCS-004-{bucket.name}",
                'title': f'Access logging disabled on bucket "{bucket.name}"',
                'description': f"Bucket '{bucket.name}' has no access logging configured.",
                'severity': SEVERITY_MEDIUM,
                'resource': f"gs://{bucket.name}",
                'cis_control': 'CIS GCP 5.3',
                'nist_control': 'AU-2, AU-12',
                'remediation': f"gsutil logging set on -b gs://[LOG_BUCKET] gs://{bucket.name}",
                'project': self.project_id,
            })
