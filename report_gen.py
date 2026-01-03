# report_gen.py
# Formats LLM output into a professional Markdown audit report.

import os
from datetime import datetime

class ReportGenerator:
    """
    Generates a Markdown report from the audit findings.
    """
    def __init__(self, target_ip):
        self.target_ip = target_ip
        self.report_content = []
        self._initialize_report()

    def _initialize_report(self):
        """Initializes the report with a header."""
        current_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.report_content.append(f"# CRA-Checker Audit Report for {self.target_ip}")
        self.report_content.append(f"**Date:** {current_date}")
        self.report_content.append(f"**Tool Version:** 1.0 (Placeholder)") # Can be updated later
        self.report_content.append("\n---\n")
        self.report_content.append("## Executive Summary")
        self.report_content.append("This report details the findings of a Cyber Resilience Act (CRA) compliance audit performed on the target system using CRA-Checker. The analysis is based on command outputs from the remote Linux server, processed locally by an Ollama language model acting as a 'Strict Auditor'.\n")
        self.report_content.append("### Disclaimer")
        self.report_content.append("This report is intended for informational purposes only and provides a preliminary assessment against a subset of CRA Annex I requirements. It is not a substitute for a comprehensive, professional security audit. All findings should be verified and acted upon by qualified security personnel.\n")
        self.report_content.append("---\n")
        self.report_content.append("## Detailed Findings\n")

    def add_finding(self, requirement_name, command_executed, raw_output, llm_analysis):
        """
        Adds a single audit finding to the report.

        Args:
            requirement_name (str): The name of the CRA requirement.
            command_executed (str): The command that was run on the remote host.
            raw_output (str): The raw output received from the command.
            llm_analysis (str): The Markdown formatted analysis from the LLM.
        """
        self.report_content.append(f"### {requirement_name}\n")
        self.report_content.append("#### Command Executed")
        self.report_content.append(f"```bash\n{command_executed}\n```\n")
        self.report_content.append("#### Raw Command Output")
        self.report_content.append(f"```\n{raw_output}\n```\n")
        self.report_content.append("#### LLM Compliance Analysis")
        self.report_content.append(f"{llm_analysis}\n")
        self.report_content.append("---\n") # Separator for findings

    def generate_report(self):
        """
        Generates and saves the Markdown report to a file.

        Returns:
            str: The path to the generated report file.
        """
        filename = f"CRA_Audit_{self.target_ip}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        report_path = os.path.join(os.getcwd(), filename) # Save in current working directory

        with open(report_path, "w", encoding="utf-8") as f:
            f.write("\n".join(self.report_content))

        return report_path

if __name__ == "__main__":
    # Example usage:
    report_gen = ReportGenerator(target_ip="192.168.1.100")

    # Simulate a finding
    mock_requirement_name_1 = "CRA Annex I (2.1) - Security by Design: Unnecessary Open Ports"
    mock_command_1 = "ss -tulpn"
    mock_raw_output_1 = """
Netid State      Recv-Q Send-Q Local Address:Port               Peer Address:Port
tcp   LISTEN     0      128    0.0.0.0:22                      0.0.0.0:*
tcp   LISTEN     0      128    0.0.0.0:80                      0.0.0.0:*
"""
    mock_llm_analysis_1 = """| Finding | CRA Annex I Section | Compliance | Remediation Steps |
|---|---|---|---|
| Open Port 80 detected | 2.1 | NON-COMPLIANT | Close port 80 if not needed or restrict access. |
| Open Port 22 detected | 2.1 | COMPLIANT | Ensure SSH is properly secured (key-based auth, strong passwords, fail2ban). |
"""
    report_gen.add_finding(mock_requirement_name_1, mock_command_1, mock_raw_output_1, mock_llm_analysis_1)

    # Simulate another finding
    mock_requirement_name_2 = "CRA Annex I (2.a) - Vulnerability Management: Unpatched Software"
    mock_command_2 = "apt list --upgradable"
    mock_raw_output_2 = """
Listing...
c6/stable 2.31-0ubuntu9.9 amd64 [upgradable from: 2.31-0ubuntu9.7]
nginx/stable 1.18.0-0ubuntu1.1 amd64 [upgradable from: 1.18.0-0ubuntu1]
"""
    mock_llm_analysis_2 = """| Finding | CRA Annex I Section | Compliance | Remediation Steps |
|---|---|---|---|
| libc6 package outdated | 2.a | NON-COMPLIANT | Update 'libc6' using `sudo apt upgrade libc6`. |
| nginx package outdated | 2.a | NON-COMPLIANT | Update 'nginx' using `sudo apt upgrade nginx`. |
"""
    report_gen.add_finding(mock_requirement_name_2, mock_command_2, mock_raw_output_2, mock_llm_analysis_2)


    generated_report_path = report_gen.generate_report()
    print(f"Report generated at: {generated_report_path}")