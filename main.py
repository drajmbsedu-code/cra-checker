# main.py
# The CLI entry point for the CRA-Checker tool.

import os
import sys
import logging
from datetime import datetime
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.prompt import Prompt

# Import custom modules
from ssh_manager import SSHManager
from audit_logic import CRA_REQUIREMENTS
from analyzer import CRAAnalyzer
from report_gen import ReportGenerator

# --- Configure Logging ---
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# --- Initialize Rich Console ---
console = Console()

def main():
    console.print(Panel(Text("CRA-Checker: Cyber Resilience Act Audit Tool", justify="center", style="bold green"), style="green"))

    # --- Load Environment Variables ---
    load_dotenv()
    REMOTE_IP = os.getenv("REMOTE_IP")
    SSH_USER = os.getenv("SSH_USER")
    SSH_PASS = os.getenv("SSH_PASS") # Can be None for key-based auth
    OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1")

    # --- Input Validation ---
    if not REMOTE_IP:
        console.print(f"[bold red]Error:[/bold red] REMOTE_IP not set in .env file.", style="red")
        sys.exit(1)
    if not SSH_USER:
        console.print(f"[bold red]Error:[/bold red] SSH_USER not set in .env file.", style="red")
        sys.exit(1)

    console.print(f"[bold blue]Target IP:[/bold blue] {REMOTE_IP}")
    console.print(f"[bold blue]SSH User:[/bold blue] {SSH_USER}")
    console.print(f"[bold blue]Ollama Model:[/bold blue] {OLLAMA_MODEL}")
    console.print("")

    # --- SSH Connection ---
    ssh_manager = None
    try:
        console.print("[yellow]Attempting SSH connection...[/yellow]")
        with console.status("[bold green]Connecting to remote host via SSH...[/bold green]", spinner="dots"):
            ssh_manager = SSHManager(hostname=REMOTE_IP, username=SSH_USER, password=SSH_PASS)
        console.print("[green]SSH connection established successfully![/green]\n")
    except Exception as e:
        console.print(f"[bold red]Error:[/bold red] SSH connection failed. {e}", style="red")
        sys.exit(1)

    # --- Initialize Analyzer and Report Generator ---
    analyzer = CRAAnalyzer(model_name=OLLAMA_MODEL)
    report_generator = ReportGenerator(target_ip=REMOTE_IP)

    # --- Audit Process with Progress Bar ---
    total_requirements = len(CRA_REQUIREMENTS)
    findings_count = 0

    console.print("[yellow]Starting CRA compliance audit...[/yellow]")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task_audit = progress.add_task("[green]Auditing requirements...", total=total_requirements)

        for req_key, req_details in CRA_REQUIREMENTS.items():
            progress.update(task_audit, description=f"[bold cyan]Auditing:[/bold cyan] {req_key}")
            console.print(f"  [bold magenta]-- {req_key} --[/bold magenta]")

            commands_to_execute = []
            if "command" in req_details:
                commands_to_execute.append(req_details["command"])
            elif "commands" in req_details:
                commands_to_execute.extend(req_details["commands"])

            combined_output = ""
            for cmd in commands_to_execute:
                console.print(f"    [dim]Executing: {cmd}[/dim]")
                stdout, stderr = ssh_manager.execute_command(cmd)
                if stdout:
                    combined_output += f"\n--- Output for '{cmd}' ---\n{stdout}"
                if stderr:
                    combined_output += f"\n--- STDERR for '{cmd}' ---\n{stderr}"
                    console.print(f"    [red]Command '{cmd}' produced stderr. Check logs.[/red]")

            if not combined_output:
                combined_output = "No output or command failed."
                console.print("    [red]Warning: No output received for this requirement's command(s).[/red]")

            # Analyze output
            console.print("    [dim]Analyzing output with Ollama...[/dim]")
            llm_analysis = analyzer.analyze_output(
                requirement_name=req_key,
                requirement_description=req_details["description"],
                command="; ".join(commands_to_execute), # Combine commands for analysis context
                command_output=combined_output
            )
            console.print("    [green]Analysis complete.[/green]")
            # console.print(llm_analysis) # For debugging

            report_generator.add_finding(
                requirement_name=req_key,
                command_executed="; ".join(commands_to_execute),
                raw_output=combined_output,
                llm_analysis=llm_analysis
            )
            findings_count += 1
            progress.update(task_audit, advance=1)
            console.print("") # Newline for better readability between requirements

    # --- Generate Report ---
    console.print("[yellow]Generating final audit report...[/yellow]")
    with console.status("[bold green]Compiling report...[/bold green]", spinner="dots"):
        report_path = report_generator.generate_report()
    console.print(f"[bold green]Audit complete![/bold green] Report saved to: [link=file://{report_path}]{report_path}[/link]\n")

    # --- Close SSH Connection ---
    if ssh_manager:
        ssh_manager.close()
    
    console.print(Panel(Text("Thank you for using CRA-Checker!", justify="center", style="bold green"), style="green"))

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[bold red]Audit interrupted by user.[/bold red]", style="red")
        sys.exit(1)
    except Exception as e:
        console.print(f"[bold red]An unexpected error occurred:[/bold red] {e}", style="red")
        sys.exit(1)