import ollama
from rich.console import Console

console = Console()

class Analyzer:
    def __init__(self, model):
        self.model = model
        self.prompt_template = """
You are a CRA Compliance Auditor. Analyze the following Linux system state.
Requirement 1: Cite the specific CRA Annex I section for every finding.
Requirement 2: If a configuration is risky (e.g., Root SSH enabled), mark as NON-COMPLIANT and provide remediation steps.
Requirement 3: Only use the provided command output; do not invent data.
Requirement 4: Output the result as a Markdown table.
"""

    def analyze(self, audit_data):
        try:
            full_prompt = f"{self.prompt_template}\n\n--- System State ---\n{audit_data}"
            response = ollama.chat(
                model=self.model,
                messages=[{'role': 'user', 'content': full_prompt}]
            )
            return response['message']['content']
        except Exception as e:
            console.log(f"[bold red]Ollama service unreachable or failed to analyze: {e}[/bold red]")
            raise
