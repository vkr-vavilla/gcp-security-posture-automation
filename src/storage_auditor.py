"""
Cloud Storage Security Auditor
checks GCS buckets for misconfigurations per CIS GCP Benchmark

CIS controls: 5.1, 5.2, 5.3, 5.4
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
            logger.error(f"Error listing buckets in {self.project_id}: {e}")
            return []

        logger.info(f"Found {len(buckets)} bucket(s) in {self.project_id}")

        for bucket in buckets:
            self._check_public_access(bucket)
            self._check_uniform_access(bucket)
            self._check_logging(bucket)
            self._check_encryption(bucket)
            self._check_versioning(bucket)

        return self.findings

    def _check_public_access(self, bucket):
        """CIS 5.1"""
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
                    'remediation': (
                        f"gsutil iam ch -d allUsers gs://{bucket.name}\n"
                        f"Then audit bucket contents for exposed sensitive data."
                    ),
                    'project': self.project_id,
                })
                break
            elif 'allAuthenticatedUsers' in members:
                self.findings.append({
                    'finding_id': f"GCS-002-{bucket.name}",
                    'title': f'Bucket "{bucket.name}" accessible to all authenticated Google users',
                    'description': (
                        f"'{role}' is granted to 'allAuthenticatedUsers' on '{bucket.name}'. "
                        f"Any Google account worldwide can access this bucket."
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
        """CIS 5.2"""
        bucket.reload()
        if not bucket.iam_configuration.uniform_bucket_level_access_enabled:
            self.findings.append({
                'finding_id': f"GCS-003-{bucket.name}",
                'title': f'Uniform bucket-level access not enabled on "{bucket.name}"',
                'description': (
                    f"Bucket '{bucket.name}' allows per-object ACLs which can silently "
                    f"override bucket IAM policies, making access control harder to audit."
                ),
                'severity': SEVERITY_MEDIUM,
                'resource': f"gs://{bucket.name}",
                'cis_control': 'CIS GCP 5.2',
                'nist_control': 'AC-3, AU-9',
                'remediation': (
                    f"gsutil uniformbucketlevelaccess set on gs://{bucket.name}\n"
                    f"Note: irreversible after 90 days."
                ),
                'project': self.project_id,
            })

    def _check_logging(self, bucket):
        """CIS 5.3"""
        bucket.reload()
        if not bucket.logging:
            self.findings.append({
                'finding_id': f"GCS-004-{bucket.name}",
                'title': f'Access logging disabled on bucket "{bucket.name}"',
                'description': (
                    f"No access logging configured for '{bucket.name}'. "
                    f"Can't audit who accessed or modified objects without it."
                ),
                'severity': SEVERITY_MEDIUM,
                'resource': f"gs://{bucket.name}",
                'cis_control': 'CIS GCP 5.3',
                'nist_control': 'AU-2, AU-12',
                'remediation': f"gsutil logging set on -b gs://[LOG_BUCKET] gs://{bucket.name}",
                'project': self.project_id,
            })

    def _check_encryption(self, bucket):
        """
        CMEK check - google-managed encryption is fine but CMEK is required for
        some compliance frameworks (FedRAMP, NIST SC-12)
        marking as LOW since default encryption is still encryption
        """
        bucket.reload()
        if not bucket.default_kms_key_name:
            self.findings.append({
                'finding_id': f"GCS-006-{bucket.name}",
                'title': f'Bucket "{bucket.name}" not using customer-managed encryption keys',
                'description': (
                    f"'{bucket.name}' uses Google-managed encryption. For NIST SC-12 / "
                    f"FedRAMP compliance, CMEK via Cloud KMS is preferred."
                ),
                'severity': SEVERITY_LOW,
                'resource': f"gs://{bucket.name}",
                'cis_control': 'CIS GCP 5.4',
                'nist_control': 'SC-12, SC-28',
                'remediation': (
                    "Create a Cloud KMS key, grant GCS SA cloudkms.cryptoKeyEncrypterDecrypter, "
                    "then set the default KMS key on the bucket."
                ),
                'project': self.project_id,
            })

    def _check_versioning(self, bucket):
        """Not a CIS control but good practice for buckets holding important data"""
        bucket.reload()
        sensitive_keywords = ['backup', 'data', 'prod', 'db', 'database', 'archive', 'logs', 'config']
        if any(kw in bucket.name.lower() for kw in sensitive_keywords):
            if not bucket.versioning_enabled:
                self.findings.append({
                    'finding_id': f"GCS-005-{bucket.name}",
                    'title': f'Versioning not enabled on "{bucket.name}"',
                    'description': (
                        f"'{bucket.name}' looks like it might hold important data but "
                        f"versioning is off. Accidental deletes would be permanent."
                    ),
                    'severity': SEVERITY_LOW,
                    'resource': f"gs://{bucket.name}",
                    'cis_control': 'N/A - Best Practice',
                    'nist_control': 'CP-9, CP-10',
                    'remediation': f"gsutil versioning set on gs://{bucket.name}",
                    'project': self.project_id,
                })
