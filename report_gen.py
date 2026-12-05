# report_gen.py
# Formats the deterministic audit verdicts and the LLM explanation into a
# professional Markdown audit report.

import os
from datetime import datetime

_CODE_FENCE = "```"


def _escape_table_cell(text):
    """Escape cell text for a Markdown table (pipes and line breaks)."""
    if text is None:
        return ""
    return str(text).replace("|", "\\|").replace("\r\n", "<br>").replace("\n", "<br>")


def _code_block(text):
    """Wrap text in a fenced code block that survives triple backticks in the text."""
    fence = _CODE_FENCE
    text = text if text is not None else ""
    while fence in text:
        fence += "`"
    return f"{fence}\n{text}\n{fence}"


class ReportGenerator:
    """
    Generates a Markdown report from the deterministic audit verdicts and the
    LLM explanation.
    """
    def __init__(self, target_ip):
        self.target_ip = target_ip
        self._llm_analysis_markdown = ""
        self._raw_audit_results = []

    def add_raw_audit_results(self, raw_audit_results: list, llm_analysis_markdown_table: str):
        """
        Stores the deterministic audit results and the LLM explanation.

        Args:
            raw_audit_results (list): A list of dictionaries, each containing raw data
                                      (rule info, command, stdout, stderr, verdict).
            llm_analysis_markdown_table (str): The explanation text produced by the LLM.
                                               Verdicts in the report come from the
                                               deterministic evaluator, never from this text.
        """
        self._raw_audit_results = raw_audit_results
        self._llm_analysis_markdown = llm_analysis_markdown_table

    def _verdict_counts(self):
        counts = {"PASS": 0, "FAIL": 0, "ERROR": 0, "ADVISORY": 0, "NOT EXECUTED": 0}
        for result in self._raw_audit_results:
            verdict = result.get("verdict")
            if verdict not in counts:
                verdict = "NOT EXECUTED" if not result.get("executed", True) else "ERROR"
            counts[verdict] += 1
        return counts

    def _compliance_summary(self, counts):
        total_rules = len(self._raw_audit_results)
        assessed_rules = counts["PASS"] + counts["FAIL"]
        unassessed = counts["ERROR"] + counts["NOT EXECUTED"]

        if unassessed > 0:
            score_display = f"N/A ({unassessed} rule(s) unassessed: ERROR or not executed)"
        elif assessed_rules == 0:
            score_display = "N/A (no rule had an objective pass/fail check)"
        else:
            score = (counts["PASS"] / assessed_rules) * 100
            score_display = f"{score:.2f}% (PASS / (PASS + FAIL), assessed {assessed_rules} of {total_rules})"

        summary = [
            "| Metric               | Value                                                 |",
            "| :------------------- | :---------------------------------------------------- |",
            f"| Total Rules Audited  | {total_rules}                                         |",
            f"| Passed (PASS)        | {counts['PASS']}                                      |",
            f"| Failed (FAIL)        | {counts['FAIL']}                                      |",
            f"| Errors (ERROR)       | {counts['ERROR']}                                      |",
            f"| Advisory (ADVISORY)  | {counts['ADVISORY']}                                   |",
            f"| Not Executed         | {counts['NOT EXECUTED']}                               |",
            f"| **Resilience Score** | **{score_display}**                                   |",
            "",
        ]
        return summary

    def _findings_table(self):
        """Deterministic findings table rendered in code; the LLM never supplies it."""
        rows = [
            "| Verdict | CRA Clause | Severity | Rule ID | Rule Name | Command Executed | Evidence |",
            "| :------ | :--------- | :------- | :------ | :-------- | :--------------- | :------- |",
        ]
        for result in self._raw_audit_results:
            verdict = result.get("verdict", "NOT ASSESSED")
            if verdict == "NOT ASSESSED":
                verdict = "NOT EXECUTED" if not result.get("executed", True) else "ERROR"
            rows.append(
                "| {verdict} | {section} | {severity} | {rule_id} | {name} | {command} | {evidence} |".format(
                    verdict=_escape_table_cell(verdict),
                    section=_escape_table_cell(result.get("section", "N/A")),
                    severity=_escape_table_cell(result.get("severity", "N/A")),
                    rule_id=_escape_table_cell(result.get("id", "N/A")),
                    name=_escape_table_cell(result.get("name", "N/A")),
                    command=_escape_table_cell(result.get("command_executed", "N/A")),
                    evidence=_escape_table_cell(result.get("verdict_detail", "")),
                )
            )
        rows.append("")
        return rows

    def generate_report(self):
        """
        Generates and saves the Markdown report to a file.

        The Resilience Score is computed from the deterministic verdicts
        (PASS, FAIL, ERROR, ADVISORY). The score is only shown when every rule
        was assessed (no ERROR and no not-executed rules), because unassessed
        rules would otherwise inflate or hide risk.

        Returns:
            str: The path to the generated report file.
        """
        filename = f"CRA_Audit_{self.target_ip}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        report_path = os.path.join(os.getcwd(), filename) # Save in current working directory

        counts = self._verdict_counts()
        current_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        report = []
        report.append(f"# CRA-Checker Audit Report for {self.target_ip}")
        report.append(f"**Date:** {current_date}")
        report.append(f"**Tool Version:** 1.1")
        report.append("\n---\n")
        report.append("## Executive Summary")
        report.append("This report details the findings of a Cyber Resilience Act (CRA) compliance audit performed on the target system using CRA-Checker. The analysis is based on command outputs from the remote Linux server. Compliance verdicts are produced by deterministic, rule-specific checks; a local Ollama language model explains the verdicts and proposes remediations but does not decide compliance. For raw command outputs, please refer to the 'Raw Command Outputs' section.\n")
        report.append("### Disclaimer")
        report.append("This report is intended for informational purposes only and provides a preliminary assessment against a subset of CRA Annex I requirements. It is not a substitute for a comprehensive, professional security audit, and it is not CRA certification. All findings should be verified and acted upon by qualified security personnel.\n")
        report.append("\n---\n")
        report.append("## Compliance Summary")
        report.extend(self._compliance_summary(counts))
        report.append("\n---\n")
        report.append("## Compliance Findings (deterministic)")
        report.append("The verdicts in this table are computed by the rule-specific checks in evaluator.py and cannot be changed by the language model.\n")
        report.extend(self._findings_table())
        report.append("\n---\n")
        report.append("## LLM Explanation (informational; verdicts above are authoritative)")
        report.append(self._llm_analysis_markdown or "No LLM explanation was produced.")
        report.append("\n---\n")
        report.append("## Raw Command Outputs (for detailed review)\n")

        for result in self._raw_audit_results:
            report.append(f"### {result['id']} - {result['name']} ({result['section']})\n")
            report.append("#### Command Executed")
            report.append(_code_block(result.get("command_executed")))
            report.append(f"**Command Source:** {result.get('command_source', 'N/A')}\n")
            report.append("#### Standard Output")
            report.append(_code_block(result.get("stdout") or "No stdout"))
            report.append("#### Standard Error")
            report.append(_code_block(result.get("stderr") or "No stderr"))
            report.append(f"**Verdict:** {result.get('verdict', 'NOT ASSESSED')} - {result.get('verdict_detail', 'No deterministic verdict recorded.')}\n")
            report.append("\n---\n")

        with open(report_path, "w", encoding="utf-8") as f:
            f.write("\n".join(report))

        return report_path

if __name__ == "__main__":
    # Example usage with fully mocked data (no SSH connection is made):
    report_gen = ReportGenerator(target_ip="192.168.1.100")

    # Mock LLM explanation (per-rule explanation lines, as produced by analyzer.py)
    mock_llm_explanation = """
RULE CRA-2.j-PORTS: Port 80 is listening on all interfaces (0.0.0.0). If this service is not required, disable it or restrict access with the firewall.
RULE CRA-2.a-UNPATCHED: The package index reports no upgradable packages. Refresh the index before trusting this result.
RULE CRA-2.d-PASSWORDS-ROOT-SSH: The shadow file could not be read with the current privileges, so empty-password accounts could not be checked. Re-run the audit with sufficient privileges; the evidence is insufficient.
RULE CRA-2.j-RUNNING-SERVICES: One service (apache2) is running. Review the list and disable the services you do not need.
"""

    # Mock raw audit results (list of dicts) with deterministic verdicts
    mock_raw_results = [
        {
            "id": "CRA-2.j-PORTS",
            "name": "Unnecessary Open Ports",
            "section": "CRA Annex I Part I (2)(j) - Limit attack surfaces",
            "description": "Checks for unnecessary open ports to reduce attack surface.",
            "severity": "critical",
            "command_executed": "ss -tulpn",
            "stdout": "Netid State      Recv-Q Send-Q Local Address:Port               Peer Address:Port\ntcp   LISTEN     0      128    0.0.0.0:80                      0.0.0.0:*",
            "stderr": "",
            "exit_code": 0,
            "command_source": "default",
            "executed": True,
            "permission_error": False,
            "execution_status": "COMPLETED",
            "verdict": "FAIL",
            "verdict_detail": "Sockets listen on non-loopback addresses outside the allowed port list: 0.0.0.0:80",
        },
        {
            "id": "CRA-2.a-UNPATCHED",
            "name": "Unpatched Software",
            "section": "CRA Annex I Part I (2)(a) - No known exploitable vulnerabilities",
            "description": "Identifies unpatched software packages that may contain known vulnerabilities.",
            "severity": "high",
            "command_executed": "apt list --upgradable",
            "stdout": "Listing...",
            "stderr": "",
            "exit_code": 0,
            "command_source": "debian",
            "executed": True,
            "permission_error": False,
            "execution_status": "COMPLETED",
            "verdict": "PASS",
            "verdict_detail": "The package manager reports no upgradable packages (based on the local package index; refresh it before trusting this result).",
        },
        {
            "id": "CRA-2.d-PASSWORDS-ROOT-SSH",
            "name": "Default/Null Passwords & Root SSH Login",
            "section": "CRA Annex I Part I (2)(d) - Protection from unauthorised access",
            "description": "Verifies that root SSH login is disabled and checks for accounts with empty or default passwords.",
            "severity": "critical",
            "command_executed": "grep -E 'Include|Match|PermitRootLogin' /etc/ssh/sshd_config\ngrep -E '^[^:]*::' /etc/shadow",
            "stdout": "PermitRootLogin no",
            "stderr": "grep: /etc/shadow: Permission denied",
            "exit_code": 2,
            "command_source": "debian",
            "executed": True,
            "permission_error": True,
            "execution_status": "ERROR - PERMISSION DENIED",
            "verdict": "ERROR",
            "verdict_detail": "Permission denied while collecting data; the rule could not be fully verified and must not be counted as compliant.",
        },
        {
            "id": "CRA-2.j-RUNNING-SERVICES",
            "name": "Running Services",
            "section": "CRA Annex I Part I (2)(j) - Limit attack surfaces",
            "description": "Lists all currently running system services to identify potentially unneeded active components.",
            "severity": "medium",
            "command_executed": "systemctl list-units --type=service --state=running",
            "stdout": "  UNIT                          LOAD   ACTIVE SUB     DESCRIPTION\n  apache2.service                 loaded active running   The Apache HTTP Server\n",
            "stderr": "",
            "exit_code": 0,
            "command_source": "default",
            "executed": True,
            "permission_error": False,
            "execution_status": "COMPLETED",
            "verdict": "ADVISORY",
            "verdict_detail": "1 running services were listed for manual review; no insecure legacy services were detected.",
        },
    ]

    report_gen.add_raw_audit_results(mock_raw_results, mock_llm_explanation)

    generated_report_path = report_gen.generate_report()
    print(f"Report generated at: {generated_report_path}")
