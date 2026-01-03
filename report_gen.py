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
        self._llm_analysis_markdown = ""
        self._raw_audit_results = []
        self._initialize_report()

    def _initialize_report(self):
        """Initializes the report with a header and placeholder for compliance summary."""
        current_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.report_content.append(f"# CRA-Checker Audit Report for {self.target_ip}")
        self.report_content.append(f"**Date:** {current_date}")
        self.report_content.append(f"**Tool Version:** 1.0 (Placeholder)") # Can be updated later
        self.report_content.append("\n---\n")
        self.report_content.append("## Executive Summary")
        self.report_content.append("This report details the findings of a Cyber Resilience Act (CRA) compliance audit performed on the target system using CRA-Checker. The analysis is based on command outputs from the remote Linux server, processed locally by an Ollama language model acting as a 'Strict Auditor'. The LLM provides a consolidated summary of findings and remediations below. For raw command outputs, please refer to the 'Raw Command Outputs' section.\n")
        self.report_content.append("### Disclaimer")
        self.report_content.append("This report is intended for informational purposes only and provides a preliminary assessment against a subset of CRA Annex I requirements. It is not a substitute for a comprehensive, professional security audit. All findings should be verified and acted upon by qualified security personnel.\n")
        self.report_content.append("\n---\n")
        self.report_content.append("## Compliance Summary")
        self.report_content.append("*(Resilience Score and overall compliance status will be inserted here.)*\n")
        self.report_content.append("\n---\n")
        self.report_content.append("## Consolidated LLM Audit Findings\n")
        # LLM analysis will be inserted here by generate_report

    def add_raw_audit_results(self, raw_audit_results: list, llm_analysis_markdown_table: str):
        """
        Stores the overall LLM analysis (as a Markdown table) and raw audit results.

        Args:
            raw_audit_results (list): A list of dictionaries, each containing raw data
                                      (rule info, command, stdout, stderr).
            llm_analysis_markdown_table (str): The Markdown table output directly from the LLM.
        """
        self._raw_audit_results = raw_audit_results
        self._llm_analysis_markdown = llm_analysis_markdown_table

    def generate_report(self):
        """
        Generates and saves the Markdown report to a file.

        Returns:
            str: The path to the generated report file.
        """
        filename = f"CRA_Audit_{self.target_ip}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        report_path = os.path.join(os.getcwd(), filename) # Save in current working directory

        # Calculate Resilience Score
        total_rules = len(self._raw_audit_results)
        compliant_count = 0
        non_compliant_count = 0
        skipped_count = 0

        # Parse LLM Markdown table to count statuses
        llm_lines = self._llm_analysis_markdown.strip().split('\n')
        if len(llm_lines) > 2: # Skip header and separator lines
            for line in llm_lines[2:]:
                # Example: | NON-COMPLIANT | CRA Annex I (2.1) - Security by Design | ...
                parts = [p.strip() for p in line.split('|') if p.strip()]
                if parts:
                    status = parts[0].upper()
                    if "COMPLIANT" in status:
                        compliant_count += 1
                    elif "NON-COMPLIANT" in status:
                        non_compliant_count += 1
                    elif "SKIPPED" in status or "N/A" in status: # Treat N/A as skipped for score calculation
                        skipped_count += 1
        
        # Consider rules that were part of execution plan but might not be in LLM output if LLM filtered them
        # For a more robust score, we should align LLM output to raw_audit_results
        # For now, let's base it on actual executed rules that produced some LLM feedback.
        rules_considered_by_llm = compliant_count + non_compliant_count + skipped_count

        resilience_score = 0
        if rules_considered_by_llm > 0:
            resilience_score = (compliant_count / rules_considered_by_llm) * 100
        
        compliance_summary = []
        compliance_summary.append(f"| Metric               | Value                                                 |")
        compliance_summary.append(f"| :------------------- | :---------------------------------------------------- |")
        compliance_summary.append(f"| Total Rules Audited  | {rules_considered_by_llm}                                         |")
        compliance_summary.append(f"| Compliant Rules      | {compliant_count}                                           |")
        compliance_summary.append(f"| Non-Compliant Rules  | {non_compliant_count}                                         |")
        compliance_summary.append(f"| Skipped Rules        | {skipped_count}                                             |")
        compliance_summary.append(f"| **Resilience Score** | **{resilience_score:.2f}%**                                   |")
        compliance_summary.append("")


        # Insert Compliance Summary and LLM analysis into the report content
        # Find insertion points
        compliance_summary_insert_index = -1
        llm_findings_insert_index = -1
        for i, line in enumerate(self.report_content):
            if line == "## Compliance Summary":
                compliance_summary_insert_index = i + 1
            if line == "## Consolidated LLM Audit Findings\n": # Look for exact string for LLM section header
                llm_findings_insert_index = i + 1 # Insert after this header
            
        if compliance_summary_insert_index != -1:
            self.report_content.insert(compliance_summary_insert_index, "\n".join(compliance_summary))

        if llm_findings_insert_index != -1:
            self.report_content.insert(llm_findings_insert_index, self._llm_analysis_markdown)
            self.report_content.insert(llm_findings_insert_index + 1, "\n---\n") # Separator
            self.report_content.insert(llm_findings_insert_index + 2, "## Raw Command Outputs (for detailed review)\n")
            
            # Add raw results
            # The previous raw result addition logic was appending to the end, now needs to insert
            raw_output_start_index = llm_findings_insert_index + 3
            for result in self._raw_audit_results:
                self.report_content.insert(raw_output_start_index, f"### {result['id']} - {result['name']} ({result['section']})\n")
                self.report_content.insert(raw_output_start_index + 1, "#### Command Executed")
                self.report_content.insert(raw_output_start_index + 2, f"```bash\n{result['command_executed']}\n```\n")
                self.report_content.insert(raw_output_start_index + 3, f"**Command Source:** {result.get('command_source', 'N/A')}\n") # Added command source
                self.report_content.insert(raw_output_start_index + 4, "#### Standard Output")
                self.report_content.insert(raw_output_start_index + 5, f"```\n{result['stdout'] if result['stdout'] else 'No stdout'}\n```\n")
                self.report_content.insert(raw_output_start_index + 6, "#### Standard Error")
                self.report_content.insert(raw_output_start_index + 7, f"```\n{result['stderr'] if result['stderr'] else 'No stderr'}\n```\n")
                self.report_content.insert(raw_output_start_index + 8, "\n---\n")
                raw_output_start_index += 9 # Increment index to insert next item correctly

        with open(report_path, "w", encoding="utf-8") as f:
            f.write("\n".join(self.report_content))

        return report_path

if __name__ == "__main__":
    # Example usage:
    report_gen = ReportGenerator(target_ip="192.168.1.100")

    # Mock LLM analysis output (Markdown table)
    mock_llm_markdown = """
| Status          | CRA Clause                          | Severity | Rule ID                   | Rule Name                           | Description                                                                     | Command Executed                                                                                                                              | Remediation                                                    |
| :-------------- | :---------------------------------- | :------- | :------------------------ | :---------------------------------- | :------------------------------------------------------------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------- |
| NON-COMPLIANT   | CRA Annex I (2.1) - Security by Design | critical | CRA-2.1-PORTS             | Unnecessary Open Ports              | Checks for unnecessary open ports to reduce attack surface.                     | `ss -tulpn`                                                                                                                                   | Close port 80 if not needed or restrict access.                |
| COMPLIANT       | CRA Annex I (2.a) - Vulnerability Management | high     | CRA-2.a-UNPATCHED         | Unpatched Software                  | Identifies unpatched software packages that may contain known vulnerabilities.  | `apt list --upgradable`                                                                                                                       | N/A                                                            |
| NON-COMPLIANT   | CRA Annex I (2.b) - Secure by Default | critical | CRA-2.b-PASSWORDS-ROOT-SSH | Default/Null Passwords & Root SSH Login | Verifies that root SSH login is disabled and checks for accounts with empty or default passwords. | `grep 'PermitRootLogin' /etc/ssh/sshd_config`<br>`grep -E '^(root|daemon)::+' /etc/shadow` | Disable root SSH login, set strong passwords.                  |
| N/A             | CRA Annex I (2.j) - Attack Surface Reduction | medium   | CRA-2.j-RUNNING-SERVICES  | Running Services                    | Lists all currently running system services to identify potentially unneeded active components. | `systemctl list-units --type=service --state=running`                                                                                     | N/A                                                            |
"""

    # Mock raw audit results (list of dicts) - now includes command_source
    mock_raw_results = [
        {
            "id": "CRA-2.1-PORTS",
            "name": "Unnecessary Open Ports",
            "section": "CRA Annex I (2.1) - Security by Design",
            "description": "Checks for unnecessary open ports to reduce attack surface.",
            "severity": "critical",
            "command_executed": "ss -tulpn",
            "stdout": "Netid State      Recv-Q Send-Q Local Address:Port               Peer Address:Port\ntcp   LISTEN     0      128    0.0.0.0:80                      0.0.0.0:*",
            "stderr": "",
            "command_source": "default"
        },
        {
            "id": "CRA-2.b-PASSWORDS-ROOT-SSH",
            "name": "Default/Null Passwords & Root SSH Login",
            "section": "CRA Annex I (2.b) - Secure by Default",
            "description": "Verifies that root SSH login is disabled and checks for accounts with empty or default passwords.",
            "severity": "critical",
            "command_executed": "grep 'PermitRootLogin' /etc/ssh/sshd_config",
            "stdout": "PermitRootLogin yes",
            "stderr": "",
            "command_source": "debian"
        },
        {
            "id": "CRA-2.a-UNPATCHED",
            "name": "Unpatched Software",
            "section": "CRA Annex I (2.a) - Vulnerability Management",
            "description": "Identifies unpatched software packages that may contain known vulnerabilities.",
            "severity": "high",
            "command_executed": "apt list --upgradable",
            "stdout": "Listing...\nc6/stable 2.31-0ubuntu9.9 amd64 [upgradable from: 2.31-0ubuntu9.7]",
            "stderr": "",
            "command_source": "debian"
        },
        {
            "id": "CRA-2.j-RUNNING-SERVICES",
            "name": "Running Services",
            "section": "CRA Annex I (2.j) - Attack Surface Reduction",
            "description": "Lists all currently running system services to identify potentially unneeded active components.",
            "severity": "medium",
            "command_executed": "systemctl list-units --type=service --state=running",
            "stdout": "  UNIT                          LOAD   ACTIVE SUB     DESCRIPTION\n  apache2.service                 loaded active running   The Apache HTTP Server\n",
            "stderr": "",
            "command_source": "default"
        }
    ]

    report_gen.add_raw_audit_results(mock_raw_results, mock_llm_markdown)
    
    generated_report_path = report_gen.generate_report()
    print(f"Report generated at: {generated_report_path}")