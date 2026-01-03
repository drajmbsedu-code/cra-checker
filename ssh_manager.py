import paramiko
from rich.console import Console

console = Console()

class SSHManager:
    def __init__(self, hostname, username, password):
        self.hostname = hostname
        self.username = username
        self.password = password
        self.client = None

    def connect(self):
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.client.connect(self.hostname, username=self.username, password=self.password, timeout=10)
            console.log(f"SSH connection to {self.hostname} established.")
        except paramiko.AuthenticationException:
            console.log(f"[bold red]Authentication failed for {self.username}@{self.hostname}. Please check your credentials.[/bold red]")
            raise
        except paramiko.SSHException as ssh_ex:
            console.log(f"[bold red]SSH connection to {self.hostname} failed: {ssh_ex}[/bold red]")
            raise
        except Exception as e:
            console.log(f"[bold red]An unexpected error occurred during SSH connection: {e}[/bold red]")
            raise

    def execute_command(self, command):
        if not self.client:
            raise Exception("SSH client not connected. Please connect first.")
        try:
            stdin, stdout, stderr = self.client.exec_command(command)
            output = stdout.read().decode('utf-8')
            error = stderr.read().decode('utf-8')
            if error:
                # Log the error but return the output as some commands write to stderr by default
                console.log(f"[yellow]Command '{command}' produced an error:\n{error}[/yellow]")
            return output, error
        except Exception as e:
            console.log(f"[bold red]An error occurred while executing command '{command}': {e}[/bold red]")
            raise

    def close(self):
        if self.client:
            self.client.close()
            console.log(f"SSH connection to {self.hostname} closed.")

