import yaml
import os
import logging

audit_tracer = logging.getLogger("audit_tracer")

def ensure_trace_handler(log_file=".audit_trace.log"):
    """
    Attach the .audit_trace.log file handler to the audit tracer if absent.

    Re-attaching on demand keeps the trace log working after tests close the
    handlers to release the file lock on Windows.
    """
    if not audit_tracer.handlers:
        handler = logging.FileHandler(log_file)
        handler.setFormatter(logging.Formatter('%(asctime)s - %(message)s'))
        audit_tracer.addHandler(handler)
        audit_tracer.setLevel(logging.INFO)
        audit_tracer.propagate = False

ensure_trace_handler()

class CommandValidator:
    """
    Allowlist validator for audit probe commands.

    A command string is accepted only when every shell segment (separated by
    newlines, ';' or '|' outside of single or double quotes) is an exact member
    of the read-only ALLOWED_COMMANDS set. Shell metacharacters that can expand
    values, redirect output or chain jobs are rejected outright. Anything that
    is not explicitly allowed is blocked, including anything appended to an
    otherwise allowed command such as "ss -tulpn; rm -rf /".
    """

    # Read-only probe commands. Multi-line probes must match line by line.
    # Every command used in commands.yaml must be present here; a command that
    # is missing from this set will be blocked by design (fail closed).
    ALLOWED_COMMANDS = frozenset({
        "ss -tulpn",
        "apt list --upgradable",
        "dnf list upgrades",
        "uname -s",
        "grep -E 'Include|Match|PermitRootLogin' /etc/ssh/sshd_config",
        "grep -E '^[^:]*::' /etc/shadow",
        "systemctl list-units --type=service --state=running",
        "uname -r",
        "cat /etc/sysctl.conf",
        "sysctl -a",
        "ufw status",
        "firewall-cmd --state",
        "netsh advfirewall show allprofiles",
    })

    # Characters that enable expansion, redirection or job control.
    _FORBIDDEN_CHARS = ("`", "$", ">", "<", "&")
    _SEPARATOR_CHARS = ("\n", ";", "|")
    _QUOTES = ("'", '"')

    def validate(self, command_string: str) -> (bool, str):
        """
        Validates a command string against the read-only allowlist.

        Args:
            command_string (str): The command to validate.

        Returns:
            tuple: (True, None) if every segment is allowed, (False, reason)
                   if the command must not run.
        """
        if not command_string or not command_string.strip():
            return False, "empty command"

        for char in self._FORBIDDEN_CHARS:
            if char in command_string:
                return False, f"forbidden shell character: '{char}'"

        segments = self._split_segments(command_string)
        if not segments:
            return False, "no command segment found"

        for segment in segments:
            if segment not in self.ALLOWED_COMMANDS:
                return False, f"command not in read-only allowlist: '{segment}'"
        return True, None

    def _split_segments(self, command_string):
        """
        Splits a command into segments on separators that are outside quotes.

        Quoting matters: the root SSH probe greps /etc/shadow with a regular
        expression containing '|' characters that must not be treated as pipes.
        """
        segments = []
        current = []
        quote = None
        for char in command_string:
            if quote is not None:
                current.append(char)
                if char == quote:
                    quote = None
            elif char in self._QUOTES:
                quote = char
                current.append(char)
            elif char in self._SEPARATOR_CHARS:
                segments.append("".join(current))
                current = []
            else:
                current.append(char)
        segments.append("".join(current))
        return [segment.strip() for segment in segments if segment.strip()]

class CRAEngine:
    """
    Loads CRA policy rules and command mappings from YAML files and generates
    an execution plan based on the target platform and distribution.
    """
    def __init__(self, policy_file='policy.yaml', commands_file='commands.yaml'):
        ensure_trace_handler()
        self.policy_file = policy_file
        self.commands_file = commands_file
        self.policy_rules = self._load_yaml(self.policy_file, 'policy')
        self.command_mappings = self._load_yaml(self.commands_file, 'command mappings')
        self.command_validator = CommandValidator()

        # Convert command_mappings list to a dictionary for easier lookup
        self._command_map_dict = {item['mapping_id']: item['commands'] for item in self.command_mappings}

    def _load_yaml(self, file_path, config_name):
        """
        Loads a YAML file safely.
        SAFETY REQUIREMENT: Using yaml.safe_load() to prevent arbitrary code execution (ACE) vulnerabilities.
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"{config_name.capitalize()} file not found: {file_path}")
        with open(file_path, 'r') as f:
            try:
                data = yaml.safe_load(f)
                if config_name == 'policy' and 'rules' in data:
                    return data['rules']
                elif config_name == 'command mappings':
                    return data
                else:
                    raise ValueError(f"Invalid {config_name} file format: {file_path}")
            except yaml.YAMLError as e:
                raise ValueError(f"Error parsing {config_name} file '{file_path}': {e}")


    def get_execution_plan(self, os_info: dict):
        """
        Generates an execution plan by joining policy rules with applicable commands.

        Args:
            os_info (dict): A dictionary containing OS details:
                            - 'id': Primary OS ID (e.g., 'debian', 'ubuntu').
                            - 'id_like': A list of IDs this OS is "like" (e.g., ['debian', 'ubuntu']).
                            - 'platform': General platform ('linux', 'windows', 'macos').

        Returns:
            list: A list of dictionaries, each representing a rule with its assigned command
                  or a 'SKIPPED' or 'BLOCKED' status.
        """
        execution_plan = []

        primary_id = os_info.get('id', 'default')
        id_likes = os_info.get('id_like', [])
        platform = os_info.get('platform', 'linux')

        for policy_rule in self.policy_rules:
            rule_id = policy_rule['id']
            mapping_id = policy_rule.get('mapping_id', rule_id) # Use id as fallback for mapping_id

            command_details = self._command_map_dict.get(mapping_id)

            if not command_details:
                # No command mapping found for this policy rule
                execution_plan.append({
                    **policy_rule,
                    "command": None,
                    "status": "SKIPPED - No Probe Defined (Missing mapping_id in commands.yaml)",
                    "mapping_id_used": mapping_id
                })
                continue

            commands_for_mapping = command_details
            selected_command = None
            command_source = "None"

            # Prioritize: primary_id -> id_likes (in order) -> platform -> default.
            # An unknown OS reports 'default' as its id; that must not short-circuit
            # platform matching, so the literal 'default' id is skipped here.
            if primary_id and primary_id != 'default' and primary_id in commands_for_mapping:
                selected_command = commands_for_mapping[primary_id]
                command_source = f"distro_id: {primary_id}"
            else:
                for liked_id in id_likes:
                    if liked_id in commands_for_mapping:
                        selected_command = commands_for_mapping[liked_id]
                        command_source = f"distro_id_like: {liked_id}"
                        break

            if not selected_command and platform and platform in commands_for_mapping:
                selected_command = commands_for_mapping[platform]
                command_source = f"platform: {platform}"

            if not selected_command and 'default' in commands_for_mapping:
                selected_command = commands_for_mapping['default']
                command_source = "default"

            if selected_command:
                is_valid, reason = self.command_validator.validate(selected_command)
                if not is_valid:
                    audit_tracer.warning(f"BLOCKED: Rule '{rule_id}' command '{selected_command}' is not allowed: '{reason}'")
                    execution_plan.append({
                        **policy_rule,
                        "command": selected_command,
                        "status": f"BLOCKED - Command Not In Read-Only Allowlist ({reason})",
                        "mapping_id_used": mapping_id,
                        "command_source": command_source
                    })
                else:
                    execution_plan.append({
                        **policy_rule,
                        "command": selected_command,
                        "status": "READY",
                        "mapping_id_used": mapping_id,
                        "command_source": command_source
                    })
            else:
                execution_plan.append({
                    **policy_rule,
                    "command": None,
                    "status": f"SKIPPED - No Probe Defined (No command for {primary_id}/{id_likes} or {platform})",
                    "mapping_id_used": mapping_id
                })

        return execution_plan

if __name__ == "__main__":
    # Example Usage for CRAEngine with CommandValidator
    try:
        cra_engine = CRAEngine(policy_file='policy.yaml', commands_file='commands.yaml')

        print("\n--- Policy Rules Loaded ---")
        for rule in cra_engine.policy_rules:
            print(f"ID: {rule['id']}, Name: {rule['name']}")

        print("\n--- Command Mappings Loaded ---")
        for mapping_id, commands in cra_engine._command_map_dict.items():
            print(f"Mapping ID: {mapping_id}, Commands: {commands.keys()}")

        # Mock OS Info for testing
        ubuntu_os_info = {'id': 'ubuntu', 'id_like': ['debian'], 'platform': 'linux'}
        fedora_os_info = {'id': 'fedora', 'id_like': ['rhel', 'centos'], 'platform': 'linux'}
        arch_os_info = {'id': 'arch', 'id_like': [], 'platform': 'linux'}
        windows_os_info = {'id': 'default', 'id_like': [], 'platform': 'windows'}

        print("\n--- Execution Plan for Ubuntu Linux (ID_LIKE debian) ---")
        ubuntu_plan = cra_engine.get_execution_plan(os_info=ubuntu_os_info)
        for item in ubuntu_plan:
            print(f"ID: {item['id']}, Status: {item['status']}, Command: {item['command']}, Source: {item.get('command_source', 'N/A')}")

        print("\n--- Execution Plan for Fedora Linux ---")
        fedora_plan = cra_engine.get_execution_plan(os_info=fedora_os_info)
        for item in fedora_plan:
            print(f"ID: {item['id']}, Status: {item['status']}, Command: {item['command']}, Source: {item.get('command_source', 'N/A')}")

        print("\n--- Execution Plan for Arch Linux (no specific commands, no ID_LIKE) ---")
        arch_plan = cra_engine.get_execution_plan(os_info=arch_os_info)
        for item in arch_plan:
            print(f"ID: {item['id']}, Status: {item['status']}, Command: {item['command']}, Source: {item.get('command_source', 'N/A')}")

        # Demonstrate the CommandValidator allowlist
        print("\n--- Testing CommandValidator ---")
        validator = CommandValidator()
        examples = [
            "ss -tulpn",
            "ss -tulpn; rm -rf /",
            "rm -rf /",
            "sudo reboot now",
            "grep 'PermitRootLogin' /etc/ssh/sshd_config\ngrep -E '^(root)::+' /etc/shadow",
        ]
        for cmd in examples:
            is_valid, reason = validator.validate(cmd)
            print(f"'{cmd}' is valid: {is_valid}" + ("" if is_valid else f", reason: {reason}"))

    except FileNotFoundError as e:
        print(f"Error: {e}")
    except ValueError as e:
        print(f"Error: {e}")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")
