import yaml
import os
import logging

# Configure logging for audit tracing to use .audit_trace.log
# Ensure this logger is distinct from any other default loggers if needed
logging.getLogger("audit_tracer").setLevel(logging.INFO)
audit_trace_handler = logging.FileHandler(".audit_trace.log")
audit_trace_handler.setFormatter(logging.Formatter('%(asctime)s - %(message)s'))
audit_tracer = logging.getLogger("audit_tracer")
if not audit_tracer.handlers: # Prevent adding multiple handlers if re-imported
    audit_tracer.addHandler(audit_trace_handler)
    audit_tracer.propagate = False # Prevent messages from being passed to the root logger

class CommandValidator:
    """
    Checks command strings against a blacklist of potentially destructive terms.
    """
    # BLACKLIST of destructive keywords. Add spaces to prevent matching substrings (e.g., 'rm' vs 'firmware').
    BLACKLIST = [
        'rm ',          # remove files
        'reboot',       # reboot system
        'shutdown',     # shutdown system
        'poweroff',     # poweroff system
        'mkfs',         # make filesystem
        'dd ',          # convert and copy a file (can be destructive)
        '> /dev/',      # redirect to /dev/ (e.g., /dev/sda, /dev/null if not careful)
        'del ',         # delete (Windows)
        'format',       # format disk
        'erase',        # erase data
        'wipe',         # wipe data
        'fdisk',        # disk partition manipulation
        'parted',       # disk partition manipulation
        'killall',      # kill processes by name (can be destructive if used broadly)
        'kill -9',      # force kill (can stop critical services)
        'chmod -R 777', # wide-open permissions
        'chown -R root /', # change ownership of root directory
    ]

    def validate(self, command_string: str) -> (bool, str):
        """
        Validates a command string against the blacklist.

        Args:
            command_string (str): The command to validate.

        Returns:
            tuple: (True, None) if valid, (False, offending_term) if blocked.
        """
        for term in self.BLACKLIST:
            if term in command_string.lower():
                return False, term
        return True, None

class CRAEngine:
    """
    Loads CRA policy rules and command mappings from YAML files and generates
    an execution plan based on the target platform and distribution.
    """
    def __init__(self, policy_file='policy.yaml', commands_file='commands.yaml'):
        self.policy_file = policy_file
        self.commands_file = commands_file
        self.policy_rules = self._load_yaml(self.policy_file, 'policy')
        self.command_mappings = self._load_yaml(self.commands_file, 'command mappings')
        self.command_validator = CommandValidator() # Initialize CommandValidator
        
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
                  or a 'skipped' or 'blocked' status.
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

            # Prioritize: primary_id -> id_likes (in order) -> platform -> default
            if primary_id and primary_id in commands_for_mapping:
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
                is_valid, offending_term = self.command_validator.validate(selected_command)
                if not is_valid:
                    audit_tracer.warning(f"BLOCKED: Rule '{rule_id}' command '{selected_command}' contains blacklisted term: '{offending_term}'")
                    execution_plan.append({
                        **policy_rule,
                        "command": selected_command,
                        "status": f"BLOCKED - Potential Destructive Command (Term: '{offending_term}')",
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
        windows_os_info = {'id': 'default', 'id_like': [], 'platform': 'windows'} # Example for Windows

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

        print("\n--- Execution Plan for Windows ---")
        windows_plan = cra_engine.get_execution_plan(os_info=windows_os_info)
        for item in windows_plan:
            print(f"ID: {item['id']}, Status: {item['status']}, Command: {item['command']}, Source: {item.get('command_source', 'N/A')}")

        # Test with a deliberately destructive command (won't be in actual YAML)
        # This part is just for demonstrating CommandValidator
        print("\n--- Testing CommandValidator ---")
        validator = CommandValidator()
        safe_cmd = "ls -la /tmp"
        unsafe_cmd_rm = "rm -rf /"
        unsafe_cmd_reboot = "sudo reboot now"

        is_valid, term = validator.validate(safe_cmd)
        print(f"'{safe_cmd}' is valid: {is_valid}")

        is_valid, term = validator.validate(unsafe_cmd_rm)
        print(f"'{unsafe_cmd_rm}' is valid: {is_valid}, offending term: {term}")

        is_valid, term = validator.validate(unsafe_cmd_reboot)
        print(f"'{unsafe_cmd_reboot}' is valid: {is_valid}, offending term: {term}")

    except FileNotFoundError as e:
        print(f"Error: {e}")
    except ValueError as e:
        print(f"Error: {e}")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")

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

        print("\n--- Execution Plan for Debian Linux ---")
        debian_plan = cra_engine.get_execution_plan(platform='linux', distro='debian')
        for item in debian_plan:
            print(f"ID: {item['id']}, Status: {item['status']}, Command: {item['command']}, Source: {item.get('command_source', 'N/A')}")
        
        print("\n--- Execution Plan for Fedora Linux ---")
        fedora_plan = cra_engine.get_execution_plan(platform='linux', distro='fedora')
        for item in fedora_plan:
            print(f"ID: {item['id']}, Status: {item['status']}, Command: {item['command']}, Source: {item.get('command_source', 'N/A')}")

        print("\n--- Execution Plan for Unknown OS (should use default) ---")
        unknown_plan = cra_engine.get_execution_plan(platform='linux', distro='unknown')
        for item in unknown_plan:
            print(f"ID: {item['id']}, Status: {item['status']}, Command: {item['command']}, Source: {item.get('command_source', 'N/A')}")

        # Test with a deliberately destructive command (won't be in actual YAML)
        # This part is just for demonstrating CommandValidator
        print("\n--- Testing CommandValidator ---")
        validator = CommandValidator()
        safe_cmd = "ls -la /tmp"
        unsafe_cmd_rm = "rm -rf /"
        unsafe_cmd_reboot = "sudo reboot now"

        is_valid, term = validator.validate(safe_cmd)
        print(f"'{safe_cmd}' is valid: {is_valid}")

        is_valid, term = validator.validate(unsafe_cmd_rm)
        print(f"'{unsafe_cmd_rm}' is valid: {is_valid}, offending term: {term}")

        is_valid, term = validator.validate(unsafe_cmd_reboot)
        print(f"'{unsafe_cmd_reboot}' is valid: {is_valid}, offending term: {term}")

    except FileNotFoundError as e:
        print(f"Error: {e}")
    except ValueError as e:
        print(f"Error: {e}")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")