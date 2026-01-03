import os
import sys
import logging
import json
from datetime import datetime
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.prompt import Prompt
from rich.table import Table # Added for rich table output
import yaml # Added for handling yaml errors in CRAEngine initialization

# Import custom modules
from ssh_manager import SSHManager
from audit_logic import CRAEngine # Changed from RuleLoader
from scanner import Scanner # New import
from analyzer import CRAAnalyzer
from report_gen import ReportGenerator

# --- Configure Logging ---
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# --- Initialize Rich Console ---
console = Console()

def main():
    # --- Startup Disclaimer ---
    console.print(Panel(
        Text("CRA-Checker: Cyber Resilience Act Audit Tool", justify="center", style="bold green") +
        Text("\nDISCLAIMER: Preliminary assessment only. Not a legal CRA certification.", justify="center", style="bold yellow"),
        style="green"
    ))

    # --- Load Environment Variables ---
    load_dotenv()
    REMOTE_IP = os.getenv("REMOTE_IP")
    SSH_USER = os.getenv("SSH_USER")
    SSH_PASS = os.getenv("SSH_PASS") # Can be None for key-based auth
    OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1")
    POLICY_FILE = os.getenv("POLICY_FILE", "policy.yaml")
    COMMANDS_FILE = os.getenv("COMMANDS_FILE", "commands.yaml")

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
    console.print(f"[bold blue]Policy File:[/bold blue] {POLICY_FILE}")
    console.print(f"[bold blue]Commands File:[/bold blue] {COMMANDS_FILE}")
    console.print("")

    # --- Initialize CRAEngine ---
    cra_engine = None
    try:
        with console.status("[bold green]Loading audit policies and commands...[/bold green]", spinner="dots"):
            cra_engine = CRAEngine(policy_file=POLICY_FILE, commands_file=COMMANDS_FILE)
        console.print("[green]Audit policies and commands loaded successfully.[/green]")
    except (FileNotFoundError, ValueError, yaml.YAMLError) as e:
        console.print(f"[bold red]Error:[/bold red] Failed to load policies or commands. {e}", style="red")
        sys.exit(1)

    # --- SSH Connection & Scanner Initialization ---
    ssh_manager = None
    scanner = None
    try:
        console.print("[yellow]Attempting SSH connection...[/yellow]")
        with console.status("[bold green]Connecting to remote host via SSH...[/bold green]", spinner="dots"):
            ssh_manager = SSHManager(hostname=REMOTE_IP, username=SSH_USER, password=SSH_PASS)
        console.print("[green]SSH connection established successfully![/green]\n")

        scanner = Scanner(ssh_manager)

        # --- Detect Remote OS Distribution and Platform ---
        with console.status("[bold green]Detecting remote OS platform and distribution...[/bold green]", spinner="dots"):
            os_info = scanner.detect_platform()
        console.print(f"[blue]Detected Remote Platform:[/blue] [bold]{os_info.get('platform', 'N/A')}[/bold]")
        console.print(f"[blue]Detected Remote OS ID:[/blue] [bold]{os_info.get('id', 'N/A')}[/bold]")
        if os_info.get('id_like'):
            console.print(f"[blue]Detected Remote OS ID_LIKE:[/blue] [bold]{', '.join(os_info['id_like'])}[/bold]\n")
        else:
            console.print("\n")

        # --- Get Execution Plan ---
        with console.status("[bold green]Generating audit execution plan...[/bold green]", spinner="dots"):
            execution_plan = cra_engine.get_execution_plan(os_info=os_info)
        
        if not execution_plan:
            console.print(f"[bold red]Error:[/bold red] No audit rules found in the execution plan. Exiting.", style="red")
            sys.exit(1)
        
        total_rules = len(execution_plan)
        ready_rules = [r for r in execution_plan if r['status'] == "READY"]
        skipped_rules = [r for r in execution_plan if r['status'].startswith("SKIPPED") ]

        console.print(f"[green]Generated execution plan:[/green] [bold]{len(ready_rules)}[/bold] rules ready, [bold]{len(skipped_rules)}[/bold] rules skipped.")
        if skipped_rules:
            skipped_table = Table(title="Skipped Rules", style="yellow")
            skipped_table.add_column("Rule ID", style="cyan")
            skipped_table.add_column("Rule Name", style="magenta")
            skipped_table.add_column("Status Reason", style="red")
            for rule in skipped_rules:
                skipped_table.add_row(rule['id'], rule['name'], rule['status'])
            console.print(skipped_table)
        console.print("\n")


    except Exception as e:
        console.print(f"[bold red]Error:[/bold red] Initial setup failed. {e}", style="red")
        if ssh_manager:
            ssh_manager.close()
        sys.exit(1)

    # --- Initialize Analyzer and Report Generator ---
    analyzer = CRAAnalyzer(model_name=OLLAMA_MODEL)
    report_generator = ReportGenerator(target_ip=REMOTE_IP)

    # --- Audit Process with Progress Bar ---
    # Only audit the "READY" rules
    auditable_rules_for_scanner = [r for r in execution_plan if r['status'] == "READY"]
    
    console.print("[yellow]Starting CRA compliance audit...[/yellow]")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console,
        transient=False, # Keep progress bar on screen after completion
    ) as progress:
        task_audit = progress.add_task("[green]Executing audit commands...", total=len(auditable_rules_for_scanner))

        # Pass the filtered execution plan to the scanner
        all_command_results = scanner.run_audit_commands(auditable_rules_for_scanner)
        
        # Manually update progress for each completed rule, since run_audit_commands doesn't use rich progress
        for _ in all_command_results:
            progress.update(task_audit, advance=1)
        
        console.print("[green]Audit command execution complete.[/green]\n")


    # --- Analyze all collected command results with Ollama ---
    console.print("[yellow]Analyzing all collected audit data with Ollama...[/yellow]")
    with console.status("[bold green]Sending data to Ollama for analysis...[/bold green]", spinner="dots"):
        llm_analysis_results = analyzer.analyze_output(json.dumps(all_command_results))
    console.print("[green]Analysis complete.[/green]\n")

    # --- Add findings to Report Generator ---
    report_generator.add_raw_audit_results(all_command_results, llm_analysis_results)
    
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