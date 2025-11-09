"""
Report Generator - turns findings list into reports
"""
import json
import os
import logging
from datetime import datetime
from collections import Counter

logger = logging.getLogger(__name__)

_SEV_RANK = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
_RISK_WEIGHTS = {'CRITICAL': 10, 'HIGH': 5, 'MEDIUM': 2, 'LOW': 1}


class ReportGenerator:
    def __init__(self, findings, output_dir='reports'):
        self.findings = findings
        self.output_dir = output_dir
        self.timestamp = datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
        self.sorted_findings = sorted(
            findings,
            key=lambda f: _SEV_RANK.get(f.get('severity', 'LOW'), 99)
        )
        os.makedirs(output_dir, exist_ok=True)

    def save_json_report(self):
        report = {
            'report_metadata': {
                'generated_at': self.timestamp,
                'tool': 'gcp-security-posture-automation',
                'version': '0.2.1',
            },
            'summary': self._build_summary(),
            'findings': self.sorted_findings,
        }
        path = os.path.join(self.output_dir, f"security_report_{self.timestamp}.json")
        with open(path, 'w') as fh:
            json.dump(report, fh, indent=2, default=str)
        logger.info(f"JSON report -> {path}")
        return path

    # TODO: add text report

    def _build_summary(self):
        severity_counts = Counter(f.get('severity', 'UNKNOWN') for f in self.findings)
        project_counts = Counter(f.get('project', 'UNKNOWN') for f in self.findings)
        by_control = {}
        for f in self.findings:
            ctrl = f.get('cis_control', 'N/A')
            by_control[ctrl] = by_control.get(ctrl, 0) + 1
        return {
            'total_findings': len(self.findings),
            'by_severity': dict(severity_counts),
            'by_project': dict(project_counts),
            'by_cis_control': by_control,
            'risk_score': sum(_RISK_WEIGHTS.get(f.get('severity', 'LOW'), 1) for f in self.findings),
        }
