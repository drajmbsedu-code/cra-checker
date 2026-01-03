import ollama
import os
import logging
import json # Added for parsing input

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# The "Strict Auditor" Instruction
STRICT_AUDITOR_PROMPT_TEMPLATE = """You are a CRA Compliance Auditor. You will be provided with a JSON list of audit results, where each item contains details about a specific audit rule, the command executed, and its standard output (stdout) and standard error (stderr).

Your task is to:
1.  Review each audit result.
2.  For each result, determine its compliance status (COMPLIANT, NON-COMPLIANT, or N/A).
3.  If NON-COMPLIANT, provide concise and actionable remediation steps.
4.  Map the findings to the 'section' and 'id' from the provided rules.
5.  Output a single, professional Markdown table that summarizes all findings.

The Markdown table MUST have the following columns in this exact order: 'Status', 'CRA Clause', 'Severity', 'Rule ID', 'Rule Name', 'Description', 'Command Executed', 'Remediation'.
- 'Status': Should be COMPLIANT, NON-COMPLIANT, or N/A.
- 'CRA Clause': Corresponds to the 'section' field from the rule.
- 'Severity': Corresponds to the 'severity' field from the rule.
- 'Rule ID': Corresponds to the 'id' field from the rule.
- 'Rule Name': Corresponds to the 'name' field from the rule.
- 'Description': Corresponds to the 'description' field from the rule.
- 'Command Executed': The command that was run.
- 'Remediation': Specific actions to take for NON-COMPLIANT items. Leave blank for COMPLIANT or N/A.

---
JSON Audit Results:
```json
{json_audit_results}
```
---
Based on the above audit results, provide your compliance assessment as a single Markdown table:
"""

class CRAAnalyzer:
    """
    Manages local Ollama API calls and applies the "Strict Auditor" prompt
    to analyze command outputs against CRA requirements.
    """
    def __init__(self, model_name="llama3.1"): # Default model as per project spec
        self.model_name = os.getenv("OLLAMA_MODEL", model_name)
        logging.info(f"Initialized CRAAnalyzer with Ollama model: {self.model_name}")

    def analyze_output(self, json_audit_results: str):
        """
        Analyzes a JSON string of command outputs using the local Ollama instance and the
        "Strict Auditor" prompt.

        Args:
            json_audit_results (str): A JSON string containing a list of dictionaries,
                                      each representing an audit rule's execution
                                      with its command output.

        Returns:
            str: The LLM's compliance assessment in Markdown table format, or an error message.
        """
        full_prompt = STRICT_AUDITOR_PROMPT_TEMPLATE.format(
            json_audit_results=json_audit_results
        )

        try:
            logging.info(f"Sending request to Ollama for analysis of {len(json.loads(json_audit_results))} rules.")
            response = ollama.chat(
                model=self.model_name,
                messages=[{'role': 'user', 'content': full_prompt}],
                options={'temperature': 0.1} # Keep temperature low for strict analysis
            )
            return response['message']['content']
        except json.JSONDecodeError as e:
            logging.error(f"Invalid JSON provided to analyzer: {e}")
            return f"Error: Invalid JSON input for analysis. Details: {e}"
        except Exception as e:
            logging.error(f"Error communicating with Ollama for audit analysis: {e}")
            return f"Error: Could not get analysis from Ollama. Ensure Ollama service is running and model '{self.model_name}' is available. Details: {e}"

if __name__ == "__main__":
    load_dotenv()
    OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1") # Default to llama3.1

    analyzer = CRAAnalyzer(model_name=OLLAMA_MODEL)

    # Example Usage: Simulate an audit with JSON input
    mock_audit_results_json = json.dumps([
        {
            "id": "CRA-2.1-PORTS",
            "name": "Unnecessary Open Ports",
            "section": "CRA Annex I (2.1) - Security by Design",
            "description": "Checks for unnecessary open ports to reduce attack surface.",
            "severity": "critical",
            "command_executed": "ss -tulpn",
            "stdout": """
Netid State      Recv-Q Send-Q Local Address:Port               Peer Address:Port
tcp   LISTEN     0      128    127.0.0.1:25                    0.0.0.0:*
tcp   LISTEN     0      128    0.0.0.0:22                      0.0.0.0:*
""",
            "stderr": ""
        },
        {
            "id": "CRA-2.b-PASSWORDS-ROOT-SSH",
            "name": "Default/Null Passwords & Root SSH Login",
            "section": "CRA Annex I (2.b) - Secure by Default",
            "description": "Verifies that root SSH login is disabled and checks for accounts with empty or default passwords.",
            "severity": "critical",
            "command_executed": "grep 'PermitRootLogin' /etc/ssh/sshd_config; grep -E '^(root|daemon)::+' /etc/shadow",
            "stdout": """
PermitRootLogin yes
root::password_hash...
""",
            "stderr": ""
        }
    ], indent=2)

    print("--- Analyzing Mock Audit Results ---")
    analysis = analyzer.analyze_output(mock_audit_results_json)
    print(analysis)