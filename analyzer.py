import ollama
import os
import logging
from dotenv import load_dotenv

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# The "Strict Auditor" Instruction
STRICT_AUDITOR_PROMPT_TEMPLATE = """You are a CRA Compliance Auditor. Analyze the following Linux system state for the "{requirement_name}".
Requirement 1: Cite the specific CRA Annex I section for every finding.
Requirement 2: If a configuration is risky (e.g., Root SSH enabled), mark as NON-COMPLIANT and provide remediation steps.
Requirement 3: Only use the provided command output; do not invent data.
Requirement 4: Output the result as a Markdown table.

---
CRA Requirement: {requirement_name}
Description: {requirement_description}
Command Executed: {command}
Command Output:
```
{command_output}
```
---
Based on the above, provide your compliance assessment:
"""

class CRAAnalyzer:
    """
    Manages local Ollama API calls and applies the "Strict Auditor" prompt
    to analyze command outputs against CRA requirements.
    """
    def __init__(self, model_name="llama3.1"): # Default model as per project spec
        self.model_name = os.getenv("OLLAMA_MODEL", model_name)
        logging.info(f"Initialized CRAAnalyzer with Ollama model: {self.model_name}")

    def analyze_output(self, requirement_name, requirement_description, command, command_output):
        """
        Analyzes the command output using the local Ollama instance and the
        "Strict Auditor" prompt.

        Args:
            requirement_name (str): The name of the CRA requirement (e.g., "CRA Annex I (2.1)").
            requirement_description (str): Description of the CRA requirement.
            command (str): The command that was executed.
            command_output (str): The raw output from the executed command.

        Returns:
            str: The LLM's compliance assessment in Markdown table format, or an error message.
        """
        full_prompt = STRICT_AUDITOR_PROMPT_TEMPLATE.format(
            requirement_name=requirement_name,
            requirement_description=requirement_description,
            command=command,
            command_output=command_output
        )

        try:
            logging.info(f"Sending request to Ollama for requirement: {requirement_name}")
            response = ollama.chat(
                model=self.model_name,
                messages=[{'role': 'user', 'content': full_prompt}],
                options={'temperature': 0.1} # Keep temperature low for strict analysis
            )
            return response['message']['content']
        except Exception as e:
            logging.error(f"Error communicating with Ollama for '{requirement_name}': {e}")
            return f"Error: Could not get analysis from Ollama. Ensure Ollama service is running and model '{self.model_name}' is available. Details: {e}"

if __name__ == "__main__":
    load_dotenv()
    OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1") # Default to llama3.1

    analyzer = CRAAnalyzer(model_name=OLLAMA_MODEL)

    # Example Usage: Simulate an audit
    mock_requirement_name = "CRA Annex I (2.1) - Security by Design: Unnecessary Open Ports"
    mock_requirement_description = "Checks for unnecessary open ports to reduce attack surface."
    mock_command = "ss -tulpn"
    mock_command_output_compliant = """
Netid State      Recv-Q Send-Q Local Address:Port               Peer Address:Port
udp   UNCONN     0      0      0.0.0.0:68                      0.0.0.0:*
tcp   LISTEN     0      128    127.0.0.1:25                    0.0.0.0:*
tcp   LISTEN     0      128    0.0.0.0:22                      0.0.0.0:*
tcp   LISTEN     0      128    :::22                           :::*
"""
    mock_command_output_non_compliant = """
Netid State      Recv-Q Send-Q Local Address:Port               Peer Address:Port
udp   UNCONN     0      0      0.0.0.0:68                      0.0.0.0:*
tcp   LISTEN     0      128    127.0.0.1:25                    0.0.0.0:*
tcp   LISTEN     0      128    0.0.0.0:80                      0.0.0.0:*
tcp   LISTEN     0      128    0.0.0.0:8080                    0.0.0.0:*
tcp   LISTEN     0      128    :::22                           :::*
"""

    print("--- Analyzing Compliant Output ---")
    compliant_analysis = analyzer.analyze_output(
        mock_requirement_name,
        mock_requirement_description,
        mock_command,
        mock_command_output_compliant
    )
    print(compliant_analysis)

    print("\n--- Analyzing Non-Compliant Output ---")
    non_compliant_analysis = analyzer.analyze_output(
        mock_requirement_name,
        mock_requirement_description,
        mock_command,
        mock_command_output_non_compliant
    )
    print(non_compliant_analysis)