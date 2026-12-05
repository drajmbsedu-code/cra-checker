import ollama
import os
import logging
import json # Added for parsing input

from dotenv import load_dotenv

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# The explainer prompt. The LLM writes per-rule explanations only; verdicts
# are produced by the deterministic evaluators in evaluator.py and are
# rendered in the report by code, so the LLM cannot change them.
EXPLAINER_PROMPT_TEMPLATE = """You are a technical writer supporting a CRA (Cyber Resilience Act) compliance auditor. You will be provided with a JSON list of audit results, where each item contains details about a specific audit rule, the command executed, its standard output (stdout) and standard error (stderr), and a DETERMINISTIC verdict (PASS, FAIL, ERROR or ADVISORY) produced by rule-specific checks.

Your task is to explain each result for a human reader. You MUST NOT change, confirm or restate any compliance verdict as your own judgement; the deterministic verdicts are authoritative and are rendered by the report itself, not by you.

For EACH audit result, output exactly one line in this format:
RULE <Rule-ID>: <one short paragraph explaining the evidence and, for FAIL results, concise remediation steps>

Explanation rules:
1.  Base the explanation only on the provided command output; do not invent data.
2.  For FAIL results, provide concise and actionable remediation steps.
3.  For ERROR results (for example a permission denied while collecting data), state that the evidence is insufficient and verification must be repeated with adequate privileges. NEVER imply that an ERROR result is compliant.
4.  For ADVISORY results, explain what the collected data means and what a reviewer should look at.
5.  Use the exact 'id' field of the rule in the RULE line. Output one line per rule in the input, in the same order. Do not output tables, headings or any verdict words of your own.

---
JSON Audit Results:
```json
{json_audit_results}
```
---
Provide one RULE line per audit result:
"""

class CRAAnalyzer:
    """
    Manages local Ollama API calls and applies the explainer prompt to describe
    the deterministic audit verdicts for a human reader.
    """
    def __init__(self, model_name="llama3.1"): # Default model as per project spec
        self.model_name = os.getenv("OLLAMA_MODEL", model_name)
        logging.info(f"Initialized CRAAnalyzer with Ollama model: {self.model_name}")

    def analyze_output(self, json_audit_results: str):
        """
        Analyzes a JSON string of command outputs using the local Ollama instance and the
        explainer prompt.

        Args:
            json_audit_results (str): A JSON string containing a list of dictionaries,
                                      each representing an audit rule's execution
                                      with its command output and deterministic verdict.

        Returns:
            str: The LLM's explanation in Markdown table format, or an error message.
        """
        full_prompt = EXPLAINER_PROMPT_TEMPLATE.format(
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
            "id": "CRA-2.j-PORTS",
            "name": "Unnecessary Open Ports",
            "section": "CRA Annex I Part I (2)(j) - Limit attack surfaces",
            "description": "Checks for unnecessary open ports to reduce attack surface.",
            "severity": "critical",
            "command_executed": "ss -tulpn",
            "stdout": """
Netid State      Recv-Q Send-Q Local Address:Port               Peer Address:Port
tcp   LISTEN     0      128    127.0.0.1:25                    0.0.0.0:*
tcp   LISTEN     0      128    0.0.0.0:22                      0.0.0.0:*
""",
            "stderr": "",
            "verdict": "PASS",
            "verdict_detail": "No unexpected public listeners; only loopback sockets and allowlisted ports.",
        },
        {
            "id": "CRA-2.d-PASSWORDS-ROOT-SSH",
            "name": "Default/Null Passwords & Root SSH Login",
            "section": "CRA Annex I Part I (2)(d) - Protection from unauthorised access",
            "description": "Verifies that root SSH login is disabled and checks for accounts with empty or default passwords.",
            "severity": "critical",
            "command_executed": "grep -E 'Include|Match|PermitRootLogin' /etc/ssh/sshd_config\ngrep -E '^[^:]*::' /etc/shadow",
            "stdout": "PermitRootLogin yes\n",
            "stderr": "grep: /etc/shadow: Permission denied",
            "verdict": "FAIL",
            "verdict_detail": "PermitRootLogin is set to 'yes': direct root SSH login is allowed.",
        }
    ], indent=2)

    print("--- Analyzing Mock Audit Results ---")
    analysis = analyzer.analyze_output(mock_audit_results_json)
    print(analysis)
