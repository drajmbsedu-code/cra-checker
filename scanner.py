import logging
from datetime import datetime

from ssh_manager import SSHManager
from audit_logic import ensure_trace_handler, CommandValidator

# Configure logging for audit tracing
# This will create or append to .audit_trace.log in the current working directory
audit_tracer = logging.getLogger("audit_tracer")
ensure_trace_handler()

class Scanner:
    """
    Orchestrates the execution of audit commands on a remote host and logs the process.

    Only rules whose execution-plan status is READY are ever executed. Rules
    with any other status (SKIPPED, BLOCKED, ...) are recorded but their
    commands are never sent to the remote host.
    """
    def __init__(self, ssh_manager: SSHManager):
        ensure_trace_handler()
        self.ssh_manager = ssh_manager
        # Re-validate every command at execution time. The execution plan is
        # validated when it is built; this second check fails closed in case a
        # hand-built or modified plan reaches the scanner.
        self.command_validator = CommandValidator()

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
                                   and a 'command' to execute or a non-READY status.

        Returns:
            list: A list of dictionaries, each containing the rule details,
                  the command executed, its stdout, stderr, exit code and an
                  'execution_status' marker (COMPLETED or an error marker).
        """
        audit_results = []
        for rule in execution_plan:
            result_entry = rule.copy() # Start with a copy of the rule details

            command_source = rule.get('command_source', 'N/A')

            if rule['status'] != "READY":
                # SKIPPED and BLOCKED rules must never reach the remote host.
                audit_tracer.info(f"[{datetime.now()}] NOT EXECUTED: {rule['id']} - {rule['status']}")
                result_entry.update({
                    "raw_output": f"NOT EXECUTED ({rule['status']})",
                    "stdout": "",
                    "stderr": "",
                    "exit_code": None,
                    "command_executed": rule.get('command'),
                    "command_source": command_source,
                    "executed": False,
                    "permission_error": False,
                    "execution_status": f"NOT EXECUTED - {rule['status']}",
                })
                audit_results.append(result_entry)
                continue

            command_to_execute = rule['command']
            is_valid, reason = self.command_validator.validate(command_to_execute)
            if not is_valid:
                audit_tracer.warning(f"[{datetime.now()}] BLOCKED AT EXECUTION: {rule['id']} - Command: {command_to_execute} - Reason: {reason}")
                result_entry.update({
                    "raw_output": f"NOT EXECUTED (failed validation: {reason})",
                    "stdout": "",
                    "stderr": "",
                    "exit_code": None,
                    "command_executed": command_to_execute,
                    "command_source": command_source,
                    "executed": False,
                    "permission_error": False,
                    "execution_status": f"BLOCKED AT EXECUTION - {reason}",
                })
                audit_results.append(result_entry)
                continue

            audit_tracer.info(f"[{datetime.now()}] EXECUTING: {rule['id']} - Command: {command_to_execute}")
            stdout, stderr, exit_code = self.ssh_manager.execute_command(command_to_execute)

            # A permission error means the data needed for the compliance
            # decision could not be collected. The result is flagged so that
            # neither the analyzer nor the report can treat it as compliant.
            permission_error = bool(stderr) and "permission denied" in stderr.lower()

            if stdout is None:
                execution_status = "ERROR - SSH EXECUTION FAILED"
            elif permission_error:
                execution_status = "ERROR - PERMISSION DENIED"
            else:
                execution_status = "COMPLETED"

            result_entry.update({
                "raw_output": f"STDOUT:\n{stdout}\nSTDERR:\n{stderr}",
                "stdout": stdout,
                "stderr": stderr,
                "exit_code": exit_code,
                "command_executed": command_to_execute,
                "command_source": command_source, # To be used in report for transparency
                "executed": True,
                "permission_error": permission_error,
                "execution_status": execution_status,
            })
            audit_results.append(result_entry)
            audit_tracer.info(
                f"[{datetime.now()}] COMPLETED: {rule['id']} - Status: {execution_status}, "
                f"Exit code: {exit_code}, STDOUT length: {len(stdout) if stdout else 0}, "
                f"STDERR length: {len(stderr) if stderr else 0}"
            )

        return audit_results

if __name__ == "__main__":
    # This block would require a mock SSHManager to run independently for testing
    # For now, it serves as a placeholder for understanding.
    print("Scanner class is designed to be integrated with SSHManager and CRAEngine.")
    print("Please run main.py for a full demonstration.")
