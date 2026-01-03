import os
import sys
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from ssh_manager import SSHManager
from audit_logic import CRA_ANNEX_I_MAP
from analyzer import Analyzer
from report_gen import write_report

load_dotenv()

def main():
    console = Console()
    console.print(Panel("[bold cyan]CRA-Checker[/bold cyan] - EU Cyber Resilience Act Compliance Auditor", expand=False))

    try:
        # Load environment variables
        remote_ip = os.getenv("REMOTE_IP")
        ssh_user = os.getenv("SSH_USER")
        ssh_pass = os.getenv("SSH_PASS")
        ollama_model = os.getenv("OLLAMA_MODEL", "llama3.2")

        if not all([remote_ip, ssh_user, ssh_pass]):
            console.print("[bold red]Error: REMOTE_IP, SSH_USER, and SSH_PASS must be set in the .env file.[/bold red]")
            sys.exit(1)

        # SSH connection and command execution
        ssh = None
        try:
            ssh = SSHManager(remote_ip, ssh_user, ssh_pass)
            ssh.connect()

            audit_data = ""
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                transient=True,
            ) as progress:
                task = progress.add_task("Executing audit commands...", total=len(CRA_ANNEX_I_MAP))
                for requirement, command in CRA_ANNEX_I_MAP.items():
                    progress.update(task, description=f"Executing: {requirement}")
                    output, error = ssh.execute_command(command)
                    audit_data += f"--- {requirement} ---\n"
                    audit_data += f"Command: {command}\n"
                    audit_data += f"Output:\n{output}\n\n"
                    progress.advance(task)
        finally:
            if ssh:
                ssh.close()

        # Analyze with Ollama
        analyzer = Analyzer(ollama_model)
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=True,
        ) as progress:
            progress.add_task("Analyzing audit data with Ollama...", total=None)
            analysis_result = analyzer.analyze(audit_data)

        # Generate and display report
        report_filename = write_report(remote_ip, analysis_result)
        console.print(f"\n[bold green]Report generated: {report_filename}[/bold green]")

        # Display results in a table
        table = Table(title="CRA Compliance Audit Summary")
        table.add_column("Requirement", style="cyan", no_wrap=True)
        table.add_column("Command", style="magenta")
        table.add_column("Status", justify="right", style="green")

        # This is a simplified representation. The actual analysis result is a markdown table.
        # For a more sophisticated display, you would parse the markdown from analysis_result.
        for requirement, command in CRA_ANNEX_I_MAP.items():
            status = "[bold green]COMPLIANT[/bold green]"  # Placeholder
            if "NON-COMPLIANT" in analysis_result and requirement in analysis_result:
                status = "[bold red]NON-COMPLIANT[/bold red]"
            table.add_row(requirement, command, status)

        console.print(table)
        console.print(f"\n[bold]Full analysis written to {report_filename}[/bold]")

    except Exception as e:
        console.print(f"\n[bold red]An unexpected error occurred: {e}[/bold red]")
        console.print("[bold red]Exiting.[/bold red]")
        sys.exit(1)


if __name__ == "__main__":
    main()
