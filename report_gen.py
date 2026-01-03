from datetime import datetime
from rich.console import Console

console = Console()

def generate_report_filename(ip):
    date_str = datetime.now().strftime("%Y-%m-%d")
    return f"CRA_Audit_{ip.replace('.', '_')}_{date_str}.md"

def write_report(ip, content):
    filename = generate_report_filename(ip)
    try:
        with open(filename, "w", encoding="utf-8") as f:
            f.write(f"# CRA Audit Report for {ip}\n\n")
            f.write(content)
        return filename
    except IOError as e:
        console.log(f"[bold red]Error writing report to file '{filename}': {e}[/bold red]")
        raise
