#!/usr/bin/env python3
"""
GCP Security Posture Automation
Author: vkr-vavilla
"""
import argparse
import sys
import logging
from datetime import datetime

from src.scc_client import SCCClient
from src.iam_auditor import IAMAuditor
from src.storage_auditor import StorageAuditor
from src.service_account_auditor import ServiceAccountAuditor
from src.report_generator import ReportGenerator

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)

# TODO: add org-level scanning
SEV_ORDER = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}


def parse_args():
    parser = argparse.ArgumentParser(description='GCP security posture audit tool')
    parser.add_argument('--projects', nargs='+', required=True)
    parser.add_argument('--output', default='reports')
    parser.add_argument('--format', choices=['json', 'text', 'both'], default='both')
    parser.add_argument('--severity', choices=['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
                        default='LOW', dest='severity_threshold')
    parser.add_argument('--verbose', '-v', action='store_true')
    return parser.parse_args()


def main():
    args = parse_args()
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    print(f"\n{'='*60}")
    print("  GCP Security Posture Automation")
    print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Projects: {', '.join(args.projects)}")
    print(f"{'='*60}\n")

    all_findings = []

    for proj in args.projects:
        print(f"[*] Scanning project: {proj}")

        try:
            scc = SCCClient(proj)
        except Exception as e:
            print(f"    [!] Could not init SCC client for {proj}: {e}")
            continue

        print("    [+] IAM audit...")
        try:
            res = IAMAuditor(proj, scc_client=scc).run_audit()
            all_findings.extend(res)
            print(f"        {len(res)} finding(s)")
        except Exception as e:
            logger.error(f"IAM audit failed for {proj}: {e}")

        print("    [+] Storage buckets...")
        try:
            res = StorageAuditor(proj).run_audit()
            all_findings.extend(res)
            print(f"        {len(res)} finding(s)")
        except Exception as e:
            logger.error(f"Storage audit failed for {proj}: {e}")

        print("    [+] Service accounts...")
        try:
            res = ServiceAccountAuditor(proj, scc_client=scc).run_audit()
            all_findings.extend(res)
            print(f"        {len(res)} finding(s)")
        except Exception as e:
            logger.error(f"SA audit failed for {proj}: {e}")

    if not all_findings:
        print("\n[*] No findings. Check credentials/permissions if this looks wrong.")
        return 0

    threshold = SEV_ORDER[args.severity_threshold]
    filtered = [f for f in all_findings
                if SEV_ORDER.get(f.get('severity', 'LOW'), 0) >= threshold]

    print(f"\n[*] Total: {len(all_findings)} findings ({len(filtered)} above threshold)")

    reporter = ReportGenerator(filtered, output_dir=args.output)
    if args.format in ('json', 'both'):
        print(f"[*] JSON -> {reporter.save_json_report()}")
    if args.format in ('text', 'both'):
        print(f"[*] Text -> {reporter.save_text_report()}")

    print(f"\n{'='*60}\n  Done.\n{'='*60}\n")
    return 0


if __name__ == '__main__':
    sys.exit(main())
