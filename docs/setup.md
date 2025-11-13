# Setup Guide

## Prerequisites

- Python 3.9+
- A GCP project with billing enabled
- APIs enabled: Cloud Resource Manager, IAM, Security Command Center, Cloud Storage

## Install

```bash
git clone https://github.com/vkr-vavilla/gcp-security-posture-automation.git
cd gcp-security-posture-automation
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Auth

**Option A - gcloud (easiest for local dev):**
```bash
gcloud auth application-default login
```

**Option B - service account key:**
```bash
export GOOGLE_APPLICATION_CREDENTIALS="/path/to/key.json"
```

> Don't commit service account key files. The .gitignore blocks *.json but double check before pushing.

## Required IAM roles

| Role | Why |
|------|-----|
| `roles/iam.securityReviewer` | Read IAM policies |
| `roles/storage.admin` | List buckets + read bucket IAM |
| `roles/iam.roleViewer` | List SAs and keys |
| `roles/securitycenter.findingsViewer` | Read SCC findings (optional) |

## Running

```bash
python main.py --projects my-gcp-lab-123456
python main.py --projects proj-a proj-b proj-c
python main.py --projects my-gcp-lab-123456 --severity HIGH --format json
```

## Tests

```bash
python -m pytest tests/ -v
```
