import logging
import os
import json
from datetime import datetime
from ssh_manager import SSHManager # Assuming SSHManager is available

# Configure logging for audit tracing
# This will create or append to .audit_trace.log in the current working directory
logging.getLogger("audit_tracer").setLevel(logging.INFO)
audit_trace_handler = logging.FileHandler(".audit_trace.log")
audit_trace_handler.setFormatter(logging.Formatter('%(asctime)s - %(message)s'))
logging.getLogger("audit_tracer").addHandler(audit_trace_handler)
audit_tracer = logging.getLogger("audit_tracer")

class Scanner:
    """
    Orchestrates the execution of audit commands on a remote host and logs the process.
    """
    def __init__(self, ssh_manager: SSHManager):
        self.ssh_manager = ssh_manager

    def detect_platform(self):
        """
        Detects the remote system's general platform and specific distribution details.

        Returns:
            dict: A dictionary containing:
                  - 'id': Primary OS ID (e.g., 'debian', 'ubuntu'), 'default' if not found.
                  - 'id_like': A list of IDs this OS is "like" (e.g., ['debian', 'ubuntu']), empty list if not found.
                  - 'platform': General platform ('linux', 'windows', 'macos').
        """
        os_info = self.ssh_manager.get_remote_os_distribution()
        audit_tracer.info(f"Detected OS Info: {os_info}")
        return os_info

    def run_audit_commands(self, execution_plan: list):
        """
        Executes commands on the remote host as per the execution plan and logs the output.

        Args:
            execution_plan (list): A list of dictionaries, each containing rule details
                                   and a 'command' to execute or a 'SKIPPED' status.

        Returns:
            list: A list of dictionaries, each containing the rule details,
                  the command executed, its stdout, and stderr.
        """
        audit_results = []
        for rule in execution_plan:
            result_entry = rule.copy() # Start with a copy of the rule details
            
            mapping_id_used = rule.get('mapping_id_used', 'N/A')
            command_source = rule.get('command_source', 'N/A')

            if rule['status'].startswith("SKIPPED"):
                audit_tracer.info(f"[{datetime.now()}] SKIPPED: {rule['id']} - {rule['status']}")
                result_entry.update({
                    "raw_output": "SKIPPED",
                    "stdout": "SKIPPED - No Probe Defined",
                    "stderr": "",
                    "command_executed": rule.get('command', 'N/A'),
                    "command_source": command_source
                })
                audit_results.append(result_entry)
                continue

            command_to_execute = rule['command']
            audit_tracer.info(f"[{datetime.now()}] EXECUTING: {rule['id']} - Command: {command_to_execute}")
            stdout, stderr = self.ssh_manager.execute_command(command_to_execute)

            # Note: paramiko's exec_command does not directly provide exit codes for channel.recv_exit_status()
            # without reading stdout/stderr first, or using a different approach.
            # For simplicity, we assume success if stdout is not None and stderr is minimal,
            # or rely on main.py to handle subsequent analysis based on content.
            # A more robust solution for exit codes would involve running `command; echo $?`
            # and parsing the last line.

            result_entry.update({
                "raw_output": f"STDOUT:\n{stdout}\nSTDERR:\n{stderr}",
                "stdout": stdout,
                "stderr": stderr,
                "command_executed": command_to_execute,
                "command_source": command_source # To be used in report for transparency
            })
            audit_results.append(result_entry)
            audit_tracer.info(f"[{datetime.now()}] COMPLETED: {rule['id']} - STDOUT length: {len(stdout) if stdout else 0}, STDERR length: {len(stderr) if stderr else 0}")
        
        return audit_results

if __name__ == "__main__":
    # This block would require a mock SSHManager to run independently for testing
    # For now, it serves as a placeholder for understanding.
    print("Scanner class is designed to be integrated with SSHManager and CRAEngine.")
    print("Please run main.py for a full demonstration.")
