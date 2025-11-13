"""
CIS Benchmark control definitions for GCP.
Reference: CIS Google Cloud Platform Foundation Benchmark v2.0.0
"""

SEVERITY_CRITICAL = 'CRITICAL'
SEVERITY_HIGH = 'HIGH'
SEVERITY_MEDIUM = 'MEDIUM'
SEVERITY_LOW = 'LOW'


class CISControl:
    def __init__(self, control_id, title, description, section, severity):
        self.control_id = control_id
        self.title = title
        self.description = description
        self.section = section
        self.severity = severity

    def __repr__(self):
        return f"CISControl({self.control_id}: {self.title})"


CIS_CONTROLS = {
    'CIS GCP 1.1': CISControl(
        control_id='CIS GCP 1.1',
        title='Ensure that corporate login credentials are used',
        description='Use corporate login credentials instead of personal accounts.',
        section='1. Identity and Access Management',
        severity=SEVERITY_HIGH
    ),
    'CIS GCP 1.3': CISControl(
        control_id='CIS GCP 1.3',
        title='Ensure that there are only GCP-managed service account keys',
        description='User-managed keys need manual rotation and can be leaked. GCP-managed keys rotate automatically.',
        section='1. Identity and Access Management',
        severity=SEVERITY_MEDIUM
    ),
    'CIS GCP 1.4': CISControl(
        control_id='CIS GCP 1.4',
        title='Ensure that service accounts do not have admin privileges',
        description='Service accounts should follow least privilege.',
        section='1. Identity and Access Management',
        severity=SEVERITY_HIGH
    ),
    'CIS GCP 1.5': CISControl(
        control_id='CIS GCP 1.5',
        title='Ensure that the default service account is not used for project access',
        description='Default Compute/App Engine SAs have broad permissions by default.',
        section='1. Identity and Access Management',
        severity=SEVERITY_MEDIUM
    ),
    'CIS GCP 1.6': CISControl(
        control_id='CIS GCP 1.6',
        title='Ensure IAM users are not assigned Service Account User role at project level',
        description='Project-level SA User role allows impersonating ANY SA in the project.',
        section='1. Identity and Access Management',
        severity=SEVERITY_HIGH
    ),
    'CIS GCP 5.1': CISControl(
        control_id='CIS GCP 5.1',
        title='Ensure Cloud Storage buckets are not publicly accessible',
        description='Buckets should not grant access to allUsers or allAuthenticatedUsers.',
        section='5. Cloud Storage',
        severity=SEVERITY_HIGH
    ),
    'CIS GCP 5.2': CISControl(
        control_id='CIS GCP 5.2',
        title='Ensure Cloud Storage buckets have uniform bucket-level access enabled',
        description='Uniform access disables legacy ACLs and makes IAM the single access control layer.',
        section='5. Cloud Storage',
        severity=SEVERITY_MEDIUM
    ),
    'CIS GCP 5.3': CISControl(
        control_id='CIS GCP 5.3',
        title='Ensure logging is enabled for Cloud Storage buckets',
        description='Access logs let you audit who accessed or modified objects.',
        section='5. Cloud Storage',
        severity=SEVERITY_MEDIUM
    ),
}


def get_control(control_id):
    """Returns None if control_id not found."""
    return CIS_CONTROLS.get(control_id)
