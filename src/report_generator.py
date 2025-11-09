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

    def save_text_report(self):
        path = os.path.join(self.output_dir, f"security_report_{self.timestamp}.txt")
        summary = self._build_summary()
        lines = []
        lines += ["=" * 70, "GCP SECURITY POSTURE AUDIT REPORT",
                  f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", "=" * 70, ""]
        lines += ["EXECUTIVE SUMMARY", "-" * 40,
                  f"Total Findings : {summary['total_findings']}",
                  f"Risk Score     : {summary['risk_score']}", ""]
        lines.append("Findings by Severity:")
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            lines.append(f"  {sev:<12}  {summary['by_severity'].get(sev, 0)}")
        lines += ["", "Findings by CIS Control:"]
        for ctrl, count in sorted(summary['by_cis_control'].items()):
            lines.append(f"  {ctrl:<30}  {count}")
        lines += ["", "=" * 70, "DETAILED FINDINGS", "=" * 70, ""]
        for idx, finding in enumerate(self.sorted_findings, start=1):
            lines += [
                f"[{idx}]  {finding.get('title', 'Unknown')}",
                f"     Severity    : {finding.get('severity', 'N/A')}",
                f"     Resource    : {finding.get('resource', 'N/A')}",
                f"     CIS Control : {finding.get('cis_control', 'N/A')}",
                f"     NIST 800-53 : {finding.get('nist_control', 'N/A')}",
                "", f"     {finding.get('description', '')}",
                "", f"     Remediation: {finding.get('remediation', '')}",
                "", "     " + "-" * 60, "",
            ]
        with open(path, 'w') as fh:
            fh.write('\n'.join(lines))
        logger.info(f"Text report -> {path}")
        return path

    @staticmethod
    def _wrap(text, width=65, indent="  "):
        words = text.split()
        lines, current = [], indent
        for word in words:
            if len(current) + len(word) + 1 > width + len(indent):
                lines.append(current.rstrip())
                current = indent + word + ' '
            else:
                current += word + ' '
        if current.strip():
            lines.append(current.rstrip())
        return lines if lines else [indent]
