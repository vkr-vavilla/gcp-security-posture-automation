# gcp-security-posture-automation

Python tool that audits GCP projects against CIS Benchmark controls and generates prioritized remediation reports. Built this as a personal project to learn GCP security and get hands-on with Security Command Center.

## What it checks

**IAM**
- Primitive roles (`roles/owner`, `roles/editor`) on human users
- `allUsers` / `allAuthenticatedUsers` bindings (makes resources public)
- `roles/iam.serviceAccountUser` granted at project level (CIS 1.6)
- Admin role sprawl

**Cloud Storage**
- Publicly accessible buckets (CIS 5.1)
- Uniform bucket-level access disabled (CIS 5.2)
- Access logging not configured (CIS 5.3)
- No CMEK (CIS 5.4)
- Versioning off on data buckets

**Service Accounts**
- User-managed SA keys (CIS 1.3)
- Default Compute/App Engine SA in use (CIS 1.5)
- SA with admin roles via SCC cross-reference (CIS 1.4)

## Setup

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
gcloud auth application-default login
```

You'll need at minimum `roles/iam.securityReviewer` and `roles/storage.admin` on the projects you're auditing.

## Usage

```bash
# single project
python main.py --projects my-gcp-lab-123456

# multiple projects, only HIGH+, json output only
python main.py --projects proj-a proj-b --severity HIGH --format json

# debug logging
python main.py --projects my-gcp-lab-123456 --verbose
```

## Running tests

```bash
python -m pytest tests/ -v
```

Tests mock all GCP API calls so no real credentials needed.

## Sample output

See `reports/sample_report_2024-11-15.json` for an example run against my personal lab.

## CIS controls covered

| Control | Description |
|---------|-------------|
| CIS GCP 1.1 | No primitive roles / public bindings |
| CIS GCP 1.3 | No user-managed SA keys |
| CIS GCP 1.4 | SA should not have admin roles |
| CIS GCP 1.5 | Avoid default Compute SA |
| CIS GCP 1.6 | No SA User role at project level |
| CIS GCP 5.1 | No public bucket access |
| CIS GCP 5.2 | Uniform bucket-level access |
| CIS GCP 5.3 | Bucket access logging |
| CIS GCP 5.4 | CMEK encryption |

NIST SP 800-53 control mappings included in each finding (AC-2, AC-3, AC-6, AU-2, AU-12, IA-5, SC-12, SC-28, CP-9).

## Limitations / stuff I want to add

- No org-level scanning yet, each project scanned independently
- Doesnt check Compute Engine firewall rules or VPC configs (would be good to add)
- Risk score is a simple weighted sum, not a formal framework score
- Would be nice to add CSV output for pasting into spreadsheets
