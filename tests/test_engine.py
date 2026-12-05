import pytest
from unittest import mock
import os
import sys
import json
import logging
from io import StringIO

import paramiko
import yaml

# Ensure project root is in path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Modules under test
from audit_logic import CRAEngine, CommandValidator
from ssh_manager import SSHManager
from scanner import Scanner
from analyzer import CRAAnalyzer
from evaluator import (
    evaluate_rule,
    REGISTERED_CHECKS,
    VERDICT_PASS,
    VERDICT_FAIL,
    VERDICT_ERROR,
    VERDICT_ADVISORY,
)
from report_gen import ReportGenerator
from main import main # Import main to test overall flow

# --- Mock Data ---

MOCK_POLICY_YAML_CONTENT = """
policy_name: "CRA Annex I Essential Requirements"
version: "1.1"
rules:
  - id: "CRA-2.j-PORTS"
    mapping_id: "CHECK_OPEN_PORTS"
    name: "Unnecessary Open Ports"
    section: "CRA Annex I Part I (2)(j) - Limit attack surfaces"
    description: "Identify all active listening ports and services."
    severity: "critical"
    check:
      type: listening_ports
      allowed_public_ports: [22]
  - id: "CRA-2.a-UNPATCHED"
    mapping_id: "CHECK_UNPATCHED_SW"
    name: "Absence of Known Vulnerabilities"
    section: "CRA Annex I Part I (2)(a) - No known exploitable vulnerabilities"
    description: "Check for unpatched packages/updates."
    severity: "high"
    check:
      type: upgradable_packages
  - id: "CRA-2.d-ROOT-SSH"
    mapping_id: "CHECK_ROOT_SSH_LOGIN"
    name: "Secure by Default - Root SSH"
    section: "CRA Annex I Part I (2)(d) - Protection from unauthorised access"
    description: "Verify SSH hardening and root login status."
    severity: "critical"
    check:
      type: root_ssh_hardening
  - id: "CRA-INVALID-MAPPING"
    mapping_id: "NON_EXISTENT_MAPPING" # This mapping ID will not be in MOCK_COMMANDS_YAML_CONTENT
    name: "Invalid Mapping Test"
    section: "CRA Annex I (99.9)"
    description: "This rule tests a non-existent command mapping."
    severity: "low"
  - id: "CRA-2.j-FIREWALL"
    mapping_id: "CHECK_FIREWALL_STATUS"
    name: "Firewall Status"
    section: "CRA Annex I Part I (2)(j) - Limit attack surfaces"
    description: "Checks the status of the system firewall."
    severity: "high"
    check:
      type: firewall_state
  - id: "CRA-2.c-SECURE-CONFIG"
    mapping_id: "CHECK_SECURE_CONFIG"
    name: "Secure Configuration Practice"
    section: "CRA Annex I Part I (2)(c) - Security updates"
    description: "Verify general secure configuration practices."
    severity: "medium"
  - id: "CRA-BLOCKED-RULE"
    mapping_id: "CHECK_BLOCKED"
    name: "Blocked Command Test"
    section: "CRA Annex I (test)"
    description: "Rule whose command is not allowlisted and must never run."
    severity: "high"
"""

MOCK_COMMANDS_YAML_CONTENT = """
- mapping_id: "CHECK_OPEN_PORTS"
  commands:
    default: "ss -tulpn"
    ubuntu: "ss -tulpn"
    debian: "ss -tulpn"
    fedora: "ss -tulpn"
- mapping_id: "CHECK_UNPATCHED_SW"
  commands:
    ubuntu: "apt list --upgradable"
    debian: "apt list --upgradable"
    fedora: "dnf list upgrades"
- mapping_id: "CHECK_ROOT_SSH_LOGIN"
  commands:
    default: |
      grep -E 'Include|Match|PermitRootLogin' /etc/ssh/sshd_config
      grep -E '^[^:]*::' /etc/shadow
- mapping_id: "CHECK_FIREWALL_STATUS"
  commands:
    default: "ufw status"
    fedora: "firewall-cmd --state"
    windows: "netsh advfirewall show allprofiles"
- mapping_id: "CHECK_SECURE_CONFIG"
  commands:
    default: "cat /etc/sysctl.conf"
    debian: "sysctl -a"
- mapping_id: "CHECK_BLOCKED"
  commands:
    default: "ss -tulpn; rm -rf /tmp/cra_test"
"""

MOCK_ROOT_SSH_PROBE = (
    "grep -E 'Include|Match|PermitRootLogin' /etc/ssh/sshd_config\n"
    "grep -E '^[^:]*::' /etc/shadow"
)

# --- Fixtures ---

@pytest.fixture
def mock_policy_file(tmp_path):
    """Creates a temporary policy.yaml file for testing."""
    f = tmp_path / "policy.yaml"
    f.write_text(MOCK_POLICY_YAML_CONTENT)
    return str(f)

@pytest.fixture
def mock_commands_file(tmp_path):
    """Creates a temporary commands.yaml file for testing."""
    f = tmp_path / "commands.yaml"
    f.write_text(MOCK_COMMANDS_YAML_CONTENT)
    return str(f)

@pytest.fixture
def mock_ssh_manager():
    """Mocks the SSHManager class instance used by Scanner and main."""
    with mock.patch('ssh_manager.SSHManager') as MockSSHManager:
        instance = MockSSHManager.return_value
        # Default mock responses (execute_command returns a 3-tuple)
        instance.execute_command.return_value = ("mock_stdout", "", 0)
        instance.get_remote_os_distribution.return_value = {'id': 'ubuntu', 'id_like': ['debian'], 'platform': 'linux'}
        yield instance

@pytest.fixture
def mock_cra_engine(mock_policy_file, mock_commands_file):
    """Builds CRAEngine from temporary YAML files."""
    return CRAEngine(policy_file=mock_policy_file, commands_file=mock_commands_file)

@pytest.fixture
def mock_scanner(mock_ssh_manager):
    """Builds Scanner with a mocked SSHManager."""
    return Scanner(mock_ssh_manager)

@pytest.fixture
def mock_analyzer():
    """Mocks the CRAAnalyzer class."""
    with mock.patch('analyzer.CRAAnalyzer') as MockCRAAnalyzer:
        instance = MockCRAAnalyzer.return_value
        instance.analyze_output.return_value = "Mock LLM Analysis Markdown Table"
        yield instance

@pytest.fixture
def mock_report_generator():
    """Mocks the ReportGenerator class."""
    with mock.patch('report_gen.ReportGenerator') as MockReportGenerator:
        instance = MockReportGenerator.return_value
        instance.generate_report.return_value = "/mock/path/to/report.md"
        yield instance

@pytest.fixture
def mock_env(monkeypatch):
    """Mocks environment variables required by main.py (key/agent auth only)."""
    monkeypatch.setenv("REMOTE_IP", "192.168.1.100")
    monkeypatch.setenv("SSH_USER", "testuser")
    monkeypatch.setenv("REMOTE_PORT", "22")
    monkeypatch.setenv("SSH_KEY_FILE", "")
    monkeypatch.setenv("OLLAMA_MODEL", "mock-model")
    monkeypatch.setenv("POLICY_FILE", "policy.yaml")
    monkeypatch.setenv("COMMANDS_FILE", "commands.yaml")

@pytest.fixture
def mock_os_path_exists(monkeypatch, tmp_path):
    """
    Mocks os.path.exists to simulate presence of policy/commands YAMLs and log/report files.
    Crucially, it calls the original os.path.exists for other paths to avoid RecursionError
    with functions like load_dotenv().
    """
    original_os_path_exists = os.path.exists
    mocked_file_names = [
        "policy.yaml",
        "commands.yaml",
        ".audit_trace.log",
        "tests/sample_compliance_report.md"
    ]

    def mock_exists(path):
        path_str = str(path)
        if any(path_str.endswith(f_name) for f_name in mocked_file_names):
            return True
        return original_os_path_exists(path)

    monkeypatch.setattr('os.path.exists', mock_exists)

@pytest.fixture
def mock_ollama_chat():
    """Mocks the ollama.chat function to return a predefined Markdown response."""
    with mock.patch('ollama.chat') as mock_chat:
        mock_chat.return_value = {
            'message': {
                'content': """
| Verdict        | CRA Clause                          | Severity | Rule ID               | Rule Name                       | Command Executed                        | Explanation / Remediation   |
| :------------- | :---------------------------------- | :------- | :-------------------- | :------------------------------ | :-------------------------------------- | :-------------------------- |
| PASS           | CRA Annex I (2.1) - Security by Design | critical | CRA-2.j-PORTS         | Unnecessary Open Ports          | `ss -tulpn`                             | No unexpected listeners.    |
| FAIL           | CRA Annex I (2.a) - Vulnerability Management | high     | CRA-2.a-UNPATCHED     | Absence of Known Vulnerabilities | `apt list --upgradable`                 | Update 'nginx'.             |
| PASS           | CRA Annex I (2.b)                   | critical | CRA-2.d-ROOT-SSH      | Secure by Default - Root SSH    | `grep 'PermitRootLogin' ...`            | No action required.         |
| ERROR          | CRA Annex I (99.9)                  | low      | CRA-INVALID-MAPPING   | Invalid Mapping Test            | (not executed)                          | Evidence insufficient.      |
| FAIL           | CRA Annex I (2.f)                   | high     | CRA-2.j-FIREWALL      | Firewall Status                 | `ufw status`                            | Enable the firewall.        |
| ADVISORY       | CRA Annex I (2.c)                   | medium   | CRA-2.c-SECURE-CONFIG | Secure Configuration Practice   | `sysctl -a`                             | Review manually.            |
"""
            }
        }
        yield mock_chat

@pytest.fixture(autouse=True)
def cleanup_test_files():
    """Ensures .audit_trace.log and sample report files are clean before and after each test."""
    log_file = ".audit_trace.log"
    report_file = "tests/sample_compliance_report.md"

    if os.path.exists(log_file):
        try:
            os.remove(log_file)
        except OSError:
            pass
    if os.path.exists(report_file):
        try:
            os.remove(report_file)
        except OSError:
            pass

    yield # Run the actual test

    # Explicitly close and remove handlers for audit_tracer to release the file lock on Windows
    audit_tracer_logger = logging.getLogger("audit_tracer")
    for handler in list(audit_tracer_logger.handlers):
        handler.close()
        audit_tracer_logger.removeHandler(handler)

    if os.path.exists(log_file):
        try:
            os.remove(log_file)
        except OSError as e:
            print(f"Warning: Could not remove {log_file} during cleanup: {e}")

    if os.path.exists(report_file):
        try:
            os.remove(report_file)
        except OSError as e:
            print(f"Warning: Could not remove {report_file} during cleanup: {e}")


# --- Test CommandValidator (allowlist) ---

def test_command_validator_allows_allowlisted_readonly_commands():
    """Every allowlisted read-only command validates."""
    validator = CommandValidator()
    for command in [
        "ss -tulpn",
        "apt list --upgradable",
        "dnf list upgrades",
        "uname -r",
        "uname -s",
        "ufw status",
        "firewall-cmd --state",
        "netsh advfirewall show allprofiles",
        "systemctl list-units --type=service --state=running",
        "grep -E 'Include|Match|PermitRootLogin' /etc/ssh/sshd_config",
        "grep -E '^[^:]*::' /etc/shadow",
        "cat /etc/sysctl.conf",
        "sysctl -a",
    ]:
        is_valid, reason = validator.validate(command)
        assert is_valid is True, f"'{command}' should be allowed (reason: {reason})"
        assert reason is None

def test_command_validator_blocks_destructive_and_injected_commands():
    """Destructive commands and appended/expanded payloads are blocked."""
    validator = CommandValidator()
    blocked_commands = [
        "rm -rf /",                                     # plain destructive
        "sudo reboot now",                              # state changing
        "mkfs.ext4 /dev/sdb1",                          # destructive
        "dd if=/dev/zero of=/dev/sda",                  # destructive
        "chmod -R 777 /",                               # destructive
        "shutdown -h now",                              # state changing
        "cat /etc/shadow",                              # not allowlisted
        "ss -tulpn; rm -rf /",                          # REQUIRED case: appended payload
        "ss -tulpn && rm -rf /",                        # chained payload (also '&' forbidden)
        "uname -r | tee /tmp/evil",                     # pipe to non-allowlisted command
        "echo $(whoami)",                               # command substitution
        "echo `id`",                                    # backtick substitution
        "echo x > /etc/passwd",                         # redirection
    ]
    for command in blocked_commands:
        is_valid, reason = validator.validate(command)
        assert is_valid is False, f"'{command}' must be blocked"
        assert reason, f"'{command}' must report a blocking reason"

def test_multi_line_root_ssh_probe_passes_allowlist():
    """The multi-line root SSH probe (sshd_config + /etc/shadow grep) is allowlisted."""
    validator = CommandValidator()
    is_valid, reason = validator.validate(MOCK_ROOT_SSH_PROBE)
    assert is_valid is True, f"Root SSH probe must pass the allowlist (reason: {reason})"

def test_every_command_in_commands_yaml_passes_allowlist():
    """REQUIRED: every command configured in the real commands.yaml passes the allowlist."""
    validator = CommandValidator()
    commands_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "commands.yaml"))
    with open(commands_path, "r", encoding="utf-8") as f:
        mappings = yaml.safe_load(f)
    assert mappings, "commands.yaml must contain command mappings"
    checked = 0
    for mapping in mappings:
        for distro, command in mapping["commands"].items():
            is_valid, reason = validator.validate(command)
            assert is_valid is True, (
                f"Command for {mapping['mapping_id']} ({distro}) must pass the allowlist: "
                f"{command!r} -> {reason}"
            )
            checked += 1
    assert checked >= 10, "Expected at least 10 commands to be checked in commands.yaml"


# --- Test SSHManager ---

def test_ssh_manager_uses_reject_policy_and_key_auth():
    """REQUIRED: unknown host keys are rejected; authentication is key/agent only."""
    with mock.patch('paramiko.SSHClient') as MockSSHClient:
        client_instance = MockSSHClient.return_value
        SSHManager(hostname="203.0.113.10", username="audit", port=2222, key_filename="/tmp/id_test")
        policy = client_instance.set_missing_host_key_policy.call_args[0][0]
        assert isinstance(policy, paramiko.RejectPolicy), "SSHManager must use RejectPolicy"
        assert not isinstance(policy, paramiko.AutoAddPolicy)
        client_instance.connect.assert_called_once_with(
            hostname="203.0.113.10",
            username="audit",
            port=2222,
            key_filename="/tmp/id_test",
            timeout=10,
            allow_agent=True,
            look_for_keys=True,
        )
        assert "password" not in client_instance.connect.call_args.kwargs

def test_ssh_manager_does_not_accept_password():
    """REQUIRED: password authentication is removed from the API entirely."""
    with mock.patch('paramiko.SSHClient'):
        with pytest.raises(TypeError):
            SSHManager(hostname="203.0.113.10", username="audit", password="super-secret")

def test_reject_policy_rejects_unknown_host_keys():
    """REQUIRED: the RejectPolicy raises for an unknown host key."""
    fake_key = mock.Mock()
    fake_key.get_name.return_value = "ssh-ed25519"
    fake_key.get_fingerprint.return_value = b"\x00" * 32
    policy = paramiko.RejectPolicy()
    with pytest.raises(paramiko.SSHException):
        policy.missing_host_key(mock.Mock(), "unknown-host.example.com", fake_key)

def test_execute_command_returns_exit_code():
    """execute_command returns (stdout, stderr, exit_code)."""
    with mock.patch('paramiko.SSHClient') as MockSSHClient:
        client_instance = MockSSHClient.return_value
        fake_stdout = mock.MagicMock()
        fake_stdout.read.return_value = b"5.15.0-generic\n"
        fake_channel = mock.MagicMock()
        fake_channel.recv_exit_status.return_value = 0
        fake_stdout.channel = fake_channel
        fake_stderr = mock.MagicMock()
        fake_stderr.read.return_value = b""
        client_instance.exec_command.return_value = (mock.MagicMock(), fake_stdout, fake_stderr)
        manager = SSHManager(hostname="203.0.113.10", username="audit")
        stdout, stderr, exit_code = manager.execute_command("uname -r")
        assert stdout == "5.15.0-generic"
        assert stderr == ""
        assert exit_code == 0


# --- Test CRAEngine ---

def test_cra_engine_load_yaml(mock_cra_engine):
    """Test if CRAEngine correctly loads policy and command YAMLs."""
    assert mock_cra_engine.policy_rules is not None
    assert isinstance(mock_cra_engine.policy_rules, list)
    assert len(mock_cra_engine.policy_rules) == 7

    assert mock_cra_engine.command_mappings is not None
    assert isinstance(mock_cra_engine.command_mappings, list)
    assert len(mock_cra_engine.command_mappings) == 6

    assert "CRA-2.j-PORTS" in [r['id'] for r in mock_cra_engine.policy_rules]
    assert "CHECK_OPEN_PORTS" in mock_cra_engine._command_map_dict


def test_cra_engine_get_execution_plan_ubuntu(mock_cra_engine):
    """Test get_execution_plan for Ubuntu (debian-like) distro."""
    ubuntu_os_info = {'id': 'ubuntu', 'id_like': ['debian'], 'platform': 'linux'}
    execution_plan = mock_cra_engine.get_execution_plan(os_info=ubuntu_os_info)
    assert len(execution_plan) == 7

    port_rule = next(r for r in execution_plan if r['id'] == "CRA-2.j-PORTS")
    assert port_rule['command'] == "ss -tulpn"
    assert port_rule['status'] == "READY"
    assert port_rule['command_source'] == "distro_id: ubuntu"

    ssh_rule = next(r for r in execution_plan if r['id'] == "CRA-2.d-ROOT-SSH")
    assert ssh_rule['command'] == MOCK_ROOT_SSH_PROBE + "\n"
    assert ssh_rule['status'] == "READY"
    assert ssh_rule['command_source'] == "default"

    invalid_rule = next(r for r in execution_plan if r['id'] == "CRA-INVALID-MAPPING")
    assert invalid_rule['command'] is None
    assert "SKIPPED - No Probe Defined (Missing mapping_id in commands.yaml)" in invalid_rule['status']

    firewall_rule = next(r for r in execution_plan if r['id'] == "CRA-2.j-FIREWALL")
    assert firewall_rule['command'] == "ufw status"
    assert firewall_rule['status'] == "READY"
    assert firewall_rule['command_source'] == "default"

    secure_config_rule = next(r for r in execution_plan if r['id'] == "CRA-2.c-SECURE-CONFIG")
    assert secure_config_rule['command'] == "sysctl -a"
    assert secure_config_rule['status'] == "READY"
    assert secure_config_rule['command_source'] == "distro_id_like: debian"

    blocked_rule = next(r for r in execution_plan if r['id'] == "CRA-BLOCKED-RULE")
    assert blocked_rule['status'].startswith("BLOCKED")
    assert "not in read-only allowlist" in blocked_rule['status']


def test_cra_engine_get_execution_plan_fedora(mock_cra_engine):
    """Test get_execution_plan for Fedora distro."""
    fedora_os_info = {'id': 'fedora', 'id_like': ['rhel', 'centos'], 'platform': 'linux'}
    execution_plan = mock_cra_engine.get_execution_plan(os_info=fedora_os_info)
    assert len(execution_plan) == 7

    unpatched_rule = next(r for r in execution_plan if r['id'] == "CRA-2.a-UNPATCHED")
    assert unpatched_rule['command'] == "dnf list upgrades"
    assert unpatched_rule['status'] == "READY"
    assert unpatched_rule['command_source'] == "distro_id: fedora"

    ssh_rule = next(r for r in execution_plan if r['id'] == "CRA-2.d-ROOT-SSH")
    assert ssh_rule['command'] == MOCK_ROOT_SSH_PROBE + "\n"
    assert ssh_rule['status'] == "READY"
    assert ssh_rule['command_source'] == "default"

    firewall_rule = next(r for r in execution_plan if r['id'] == "CRA-2.j-FIREWALL")
    assert firewall_rule['command'] == "firewall-cmd --state"
    assert firewall_rule['status'] == "READY"
    assert firewall_rule['command_source'] == "distro_id: fedora"

    secure_config_rule = next(r for r in execution_plan if r['id'] == "CRA-2.c-SECURE-CONFIG")
    assert secure_config_rule['command'] == "cat /etc/sysctl.conf"
    assert secure_config_rule['status'] == "READY"
    assert secure_config_rule['command_source'] == "default"


def test_cra_engine_get_execution_plan_unknown_distro(mock_cra_engine):
    """Test get_execution_plan for an unknown distro (falls back to default or skips)."""
    arch_os_info = {'id': 'arch', 'id_like': [], 'platform': 'linux'}
    execution_plan = mock_cra_engine.get_execution_plan(os_info=arch_os_info)
    assert len(execution_plan) == 7

    port_rule = next(r for r in execution_plan if r['id'] == "CRA-2.j-PORTS")
    assert port_rule['command'] == "ss -tulpn"
    assert port_rule['status'] == "READY"
    assert port_rule['command_source'] == "default"

    # Unpatched has no 'arch' and no 'default' command: skipped honestly.
    unpatched_rule = next(r for r in execution_plan if r['id'] == "CRA-2.a-UNPATCHED")
    assert unpatched_rule['command'] is None
    assert unpatched_rule['status'].startswith("SKIPPED")
    assert "No command for arch" in unpatched_rule['status']

    firewall_rule = next(r for r in execution_plan if r['id'] == "CRA-2.j-FIREWALL")
    assert firewall_rule['command'] == "ufw status"
    assert firewall_rule['status'] == "READY"
    assert firewall_rule['command_source'] == "default"

    blocked_rule = next(r for r in execution_plan if r['id'] == "CRA-BLOCKED-RULE")
    assert blocked_rule['status'].startswith("BLOCKED")


# --- Test Scanner ---

def test_scanner_detect_platform_ubuntu(mock_scanner, mock_ssh_manager):
    """Test Scanner's detect_platform for Ubuntu."""
    mock_ssh_manager.get_remote_os_distribution.return_value = {'id': 'ubuntu', 'id_like': ['debian'], 'platform': 'linux'}
    os_info = mock_scanner.detect_platform()
    assert os_info['platform'] == "linux"
    assert os_info['id'] == "ubuntu"
    assert "debian" in os_info['id_like']

def test_scanner_detect_platform_windows(mock_scanner, mock_ssh_manager):
    """Test Scanner's detect_platform for Windows."""
    mock_ssh_manager.get_remote_os_distribution.return_value = {'id': 'default', 'id_like': [], 'platform': 'windows'}
    os_info = mock_scanner.detect_platform()
    assert os_info['platform'] == "windows"
    assert os_info['id'] == "default"

def test_scanner_runs_only_ready_rules(mock_scanner, mock_ssh_manager, mock_cra_engine):
    """REQUIRED: BLOCKED rules never execute. Only READY rules reach the remote host."""
    ubuntu_os_info = {'id': 'ubuntu', 'id_like': ['debian'], 'platform': 'linux'}
    execution_plan = mock_cra_engine.get_execution_plan(os_info=ubuntu_os_info)

    ready_rules = [r for r in execution_plan if r['status'] == "READY"]
    blocked_rules = [r for r in execution_plan if r['status'].startswith("BLOCKED")]
    skipped_rules = [r for r in execution_plan if r['status'].startswith("SKIPPED")]
    assert len(ready_rules) == 5
    assert len(blocked_rules) == 1
    assert len(skipped_rules) == 1

    results = mock_scanner.run_audit_commands(execution_plan)
    assert len(results) == len(execution_plan)

    # Exactly the READY rules were executed, one call each.
    assert mock_ssh_manager.execute_command.call_count == len(ready_rules)
    for call in mock_ssh_manager.execute_command.call_args_list:
        executed_command = call.args[0]
        assert "rm -rf" not in executed_command, "BLOCKED command must never be executed"

    for result in results:
        if result['status'] == "READY":
            assert result['executed'] is True
        else:
            assert result['executed'] is False
            assert result['stdout'] == ""
            assert result['stderr'] == ""
            assert result['exit_code'] is None
            assert result['execution_status'].startswith("NOT EXECUTED")

def test_scanner_run_audit_commands_success(mock_scanner, mock_ssh_manager, mock_cra_engine):
    """Test successful command execution via Scanner for READY rules."""
    ubuntu_os_info = {'id': 'ubuntu', 'id_like': ['debian'], 'platform': 'linux'}
    execution_plan = mock_cra_engine.get_execution_plan(os_info=ubuntu_os_info)
    ready_execution_plan = [r for r in execution_plan if r['status'] == "READY"]

    mock_ssh_manager.execute_command.side_effect = [
        ("tcp   LISTEN     0      128    0.0.0.0:22", "", 0),   # CRA-2.j-PORTS
        ("Listing...\n", "", 0),                                # CRA-2.a-UNPATCHED
        ("PermitRootLogin no", "", 0),                          # CRA-2.d-ROOT-SSH
        ("vm.swappiness = 60", "", 0),                          # CRA-2.c-SECURE-CONFIG
        ("Status: active", "", 0),                              # CRA-2.j-FIREWALL
    ]

    results = mock_scanner.run_audit_commands(ready_execution_plan)

    assert len(results) == len(ready_execution_plan)
    assert mock_ssh_manager.execute_command.call_count == len(ready_execution_plan)

    port_rule_result = next(r for r in results if r['id'] == "CRA-2.j-PORTS")
    assert port_rule_result['command'] == "ss -tulpn"
    assert port_rule_result['stdout'] == "tcp   LISTEN     0      128    0.0.0.0:22"
    assert port_rule_result['stderr'] == ""
    assert port_rule_result['exit_code'] == 0
    assert port_rule_result['command_source'] == "distro_id: ubuntu"
    assert port_rule_result['executed'] is True
    assert port_rule_result['execution_status'] == "COMPLETED"

    with open(".audit_trace.log", "r") as f:
        log_content = f.read()
    assert "EXECUTING: CRA-2.j-PORTS - Command: ss -tulpn" in log_content
    assert "COMPLETED: CRA-2.j-PORTS" in log_content

def test_scanner_skipped_and_blocked_rules_are_not_executed(mock_scanner, mock_cra_engine):
    """Test Scanner records non-READY rules without executing them."""
    ubuntu_os_info = {'id': 'ubuntu', 'id_like': ['debian'], 'platform': 'linux'}
    execution_plan = mock_cra_engine.get_execution_plan(os_info=ubuntu_os_info)
    results = mock_scanner.run_audit_commands(execution_plan)

    skipped_result = next(r for r in results if r['id'] == "CRA-INVALID-MAPPING")
    assert skipped_result['executed'] is False
    assert skipped_result['stdout'] == ""
    assert "SKIPPED - No Probe Defined (Missing mapping_id in commands.yaml)" in skipped_result['status']

    blocked_result = next(r for r in results if r['id'] == "CRA-BLOCKED-RULE")
    assert blocked_result['executed'] is False
    assert blocked_result['stdout'] == ""
    assert blocked_result['status'].startswith("BLOCKED")

    with open(".audit_trace.log", "r") as f:
        log_content = f.read()
    assert "NOT EXECUTED: CRA-INVALID-MAPPING" in log_content
    assert "NOT EXECUTED: CRA-BLOCKED-RULE" in log_content

def test_scanner_permission_denied_is_flagged(mock_scanner, mock_ssh_manager, mock_cra_engine):
    """Permission errors are flagged and must never look like a clean result."""
    ubuntu_os_info = {'id': 'ubuntu', 'id_like': ['debian'], 'platform': 'linux'}
    execution_plan = mock_cra_engine.get_execution_plan(os_info=ubuntu_os_info)
    root_rule = next(r for r in execution_plan if r['id'] == "CRA-2.d-ROOT-SSH")

    mock_ssh_manager.execute_command.return_value = (
        "PermitRootLogin no",
        "grep: /etc/shadow: Permission denied",
        2,
    )

    results = mock_scanner.run_audit_commands([root_rule])
    assert len(results) == 1
    result = results[0]
    assert result['permission_error'] is True
    assert result['execution_status'] == "ERROR - PERMISSION DENIED"
    assert result['exit_code'] == 2
    assert "Permission denied" in result['stderr']


# --- Test Evaluator (deterministic verdicts) ---

def _eval_entry(stdout="", stderr="", executed=True, permission_error=False, check=None, exit_code=0):
    return {
        "id": "TEST-RULE",
        "executed": executed,
        "permission_error": permission_error,
        "stdout": stdout,
        "stderr": stderr,
        "exit_code": exit_code,
        "execution_status": "COMPLETED" if executed else "NOT EXECUTED",
        "check": check or {},
    }

def test_evaluator_ports_fail_on_public_listener():
    check = {"type": "listening_ports", "allowed_public_ports": [22]}
    entry = _eval_entry(
        stdout=(
            "Netid State      Recv-Q Send-Q Local Address:Port               Peer Address:Port\n"
            "tcp   LISTEN     0      128    0.0.0.0:22                      0.0.0.0:*\n"
            "tcp   LISTEN     0      128    0.0.0.0:8080                    0.0.0.0:*"
        ),
        check=check,
    )
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_FAIL
    assert "8080" in outcome["detail"]

def test_evaluator_ports_pass_on_loopback_and_allowed_ports():
    check = {"type": "listening_ports", "allowed_public_ports": [22]}
    entry = _eval_entry(
        stdout=(
            "Netid State      Recv-Q Send-Q Local Address:Port               Peer Address:Port\n"
            "tcp   LISTEN     0      128    127.0.0.1:25                     0.0.0.0:*\n"
            "tcp   LISTEN     0      128    0.0.0.0:22                       0.0.0.0:*"
        ),
        check=check,
    )
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_PASS

def test_evaluator_ports_advisory_on_unrecognized_output():
    check = {"type": "listening_ports", "allowed_public_ports": [22]}
    entry = _eval_entry(
        stdout="Active Connections\n  Proto Local Address          Foreign Address        State\n  TCP   0.0.0.0:80             0.0.0.0:0              LISTENING",
        check=check,
    )
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_ADVISORY

def test_evaluator_unpatched_fails_when_updates_pending():
    check = {"type": "upgradable_packages"}
    entry = _eval_entry(
        stdout=(
            "Listing...\n"
            "nginx/stable 1.18.0-0ubuntu1.1 amd64 [upgradable from: 1.18.0-0ubuntu1]\n"
            "apache2/stable 2.4.41-4ubuntu3 amd64 [upgradable from: 2.4.41-4ubuntu2]"
        ),
        check=check,
    )
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_FAIL
    assert "2 package(s)" in outcome["detail"]

def test_evaluator_unpatched_passes_when_up_to_date():
    check = {"type": "upgradable_packages"}
    entry = _eval_entry(stdout="Listing...", check=check)
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_PASS

def test_evaluator_unpatched_failed_probe_is_error():
    """A failed package-manager run must not read as a clean, compliant state."""
    check = {"type": "upgradable_packages"}
    entry = _eval_entry(stdout="Listing...", stderr="Could not get lock /var/lib/dpkg/lock", exit_code=100, check=check)
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_ERROR
    assert "exited with code 100" in outcome["detail"]

def test_real_root_ssh_probe_feeds_include_guard():
    """
    The real sshd_config probe must emit Include/Match lines, otherwise the
    evaluator's Include guard is dead code and drop-in overrides could read
    as PASS.
    """
    commands_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "commands.yaml"))
    with open(commands_path, "r", encoding="utf-8") as f:
        mappings = yaml.safe_load(f)
    root_mapping = next(m for m in mappings if m["mapping_id"] == "CRA-2.d-PASSWORDS-ROOT-SSH")
    probe = root_mapping["commands"]["default"]
    first_line = probe.strip().splitlines()[0]
    assert "Include" in first_line and "Match" in first_line and "PermitRootLogin" in first_line, (
        "The sshd_config probe must emit Include, Match and PermitRootLogin lines "
        "so the evaluator can detect drop-in configurations"
    )
    is_valid, reason = CommandValidator().validate(probe)
    assert is_valid is True, reason

def test_evaluator_root_ssh_fails_on_permit_root_login_yes():
    check = {"type": "root_ssh_hardening"}
    entry = _eval_entry(stdout="PermitRootLogin yes", check=check)
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_FAIL

def test_evaluator_root_ssh_fails_on_null_passwords():
    check = {"type": "root_ssh_hardening"}
    entry = _eval_entry(stdout="PermitRootLogin no\nroot::19876:0:99999:7:::", check=check)
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_FAIL
    assert "root" in outcome["detail"]

def test_evaluator_root_ssh_passes_when_hardened():
    check = {"type": "root_ssh_hardening"}
    entry = _eval_entry(stdout="PermitRootLogin no", check=check)
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_PASS

def test_evaluator_root_ssh_uses_first_occurrence():
    """sshd honours the first keyword occurrence; a later 'no' must not clear a 'yes'."""
    check = {"type": "root_ssh_hardening"}
    entry = _eval_entry(stdout="PermitRootLogin yes\nPermitRootLogin no", check=check)
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_FAIL

def test_evaluator_root_ssh_case_insensitive_and_match_block_ignored():
    """Keyword matching is case-insensitive; Match-block values must not decide."""
    check = {"type": "root_ssh_hardening"}
    entry = _eval_entry(stdout="permitrootlogin NO\nMatch User backup\n    PermitRootLogin yes", check=check)
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_PASS

def test_evaluator_root_ssh_include_blocks_pass():
    """With an Include directive the drop-ins were not read, so PASS is unsafe."""
    check = {"type": "root_ssh_hardening"}
    entry = _eval_entry(
        stdout="Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no",
        check=check,
    )
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_ERROR
    assert "drop-in" in outcome["detail"]

def test_evaluator_permission_error_is_never_compliant():
    """REQUIRED: a permission error must never be reported as compliant (PASS)."""
    check = {"type": "root_ssh_hardening"}
    entry = _eval_entry(
        stdout="PermitRootLogin no",
        stderr="grep: /etc/shadow: Permission denied",
        permission_error=True,
        check=check,
    )
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] != VERDICT_PASS
    assert outcome["verdict"] == VERDICT_ERROR
    assert "must not be counted as compliant" in outcome["detail"]

def test_evaluator_permission_error_never_compliant_for_ports():
    """REQUIRED: applies to every checker, not just the root SSH rule."""
    check = {"type": "listening_ports", "allowed_public_ports": [22]}
    entry = _eval_entry(
        stdout=(
            "Netid State      Recv-Q Send-Q Local Address:Port               Peer Address:Port\n"
            "tcp   LISTEN     0      128    127.0.0.1:22                     0.0.0.0:*"
        ),
        stderr="ss: /proc/net/tcp: Permission denied",
        permission_error=True,
        check=check,
    )
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] != VERDICT_PASS
    assert outcome["verdict"] == VERDICT_ERROR

def test_evaluator_not_executed_is_error():
    entry = _eval_entry(executed=False)
    entry["status"] = "BLOCKED - Command Not In Read-Only Allowlist (test)"
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_ERROR
    assert "not executed" in outcome["detail"].lower()

def test_evaluator_unknown_check_type_is_advisory():
    entry = _eval_entry(stdout="some data", check={"type": "unknown_check"})
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_ADVISORY

def test_evaluator_kernel_version_is_advisory():
    check = {"type": "kernel_version"}
    entry = _eval_entry(stdout="5.15.0-generic", check=check)
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_ADVISORY
    assert "5.15.0-generic" in outcome["detail"]

def test_evaluator_running_services_flags_legacy_services():
    check = {"type": "running_services"}
    entry = _eval_entry(
        stdout=(
            "  UNIT                          LOAD   ACTIVE SUB     DESCRIPTION\n"
            "  ssh.service                     loaded active running   OpenBSD Secure Shell server\n"
            "  telnet.socket                   loaded active listening   Telnet Server Activation Socket"
        ),
        check=check,
    )
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_FAIL
    assert "telnet.socket" in outcome["detail"]

def test_evaluator_firewall_state_fail_on_inactive():
    check = {"type": "firewall_state"}
    entry = _eval_entry(stdout="Status: inactive", check=check)
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_FAIL

def test_evaluator_firewall_state_pass_on_active():
    check = {"type": "firewall_state"}
    entry = _eval_entry(stdout="Status: active", check=check)
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_PASS

def test_evaluator_firewall_state_netsh_profiles_on():
    check = {"type": "firewall_state"}
    entry = _eval_entry(
        stdout=(
            "Firewall Policy Profile Settings:\n"
            "Profile: Domain,Public,Private\n"
            "  State                                 ON"
        ),
        check=check,
    )
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_PASS

def test_evaluator_firewall_state_ignores_comments():
    """The word 'inactive' inside a rule comment must not flip an active firewall."""
    check = {"type": "firewall_state"}
    entry = _eval_entry(
        stdout=(
            "Status: active\n"
            "To                         Action      From\n"
            "--                         ------      ----\n"
            "Anywhere on eth0           ALLOW INACTIVE    192.168.0.0/16"
        ),
        check=check,
    )
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_PASS

def test_evaluator_firewall_state_firewalld_running():
    check = {"type": "firewall_state"}
    entry = _eval_entry(stdout="running", check=check)
    outcome = evaluate_rule(entry)
    assert outcome["verdict"] == VERDICT_PASS


# --- Test Analyzer ---

def test_analyzer_prompt_forbids_verdict_changes(mock_ollama_chat):
    """The LLM must be instructed to never restate or change verdicts itself."""
    analyzer = CRAAnalyzer(model_name="mock-model")
    analyzer.analyze_output(json.dumps([{"id": "X", "verdict": "FAIL"}]))
    prompt = mock_ollama_chat.call_args[1]['messages'][0]['content']
    assert "MUST NOT change, confirm or restate any compliance verdict" in prompt
    assert "NEVER imply that an ERROR result is compliant" in prompt
    assert "RULE <Rule-ID>:" in prompt


# --- Test ReportGenerator ---

def test_report_score_uses_deterministic_verdicts(monkeypatch, tmp_path):
    """ERROR results block the score: 1 PASS, 1 FAIL, 1 ERROR, 1 ADVISORY -> N/A."""
    monkeypatch.chdir(tmp_path)
    generator = ReportGenerator(target_ip="203.0.113.5")
    raw_results = [
        {"id": "R1", "name": "n1", "section": "s", "command_executed": "c", "severity": "critical",
         "stdout": "o", "stderr": "", "command_source": "default",
         "executed": True, "verdict": "PASS", "verdict_detail": "ok"},
        {"id": "R2", "name": "n2", "section": "s", "command_executed": "c", "severity": "high",
         "stdout": "o", "stderr": "", "command_source": "default",
         "executed": True, "verdict": "FAIL", "verdict_detail": "bad"},
        {"id": "R3", "name": "n3", "section": "s", "command_executed": "c", "severity": "critical",
         "stdout": "", "stderr": "grep: /etc/shadow: Permission denied",
         "command_source": "default", "executed": True, "permission_error": True,
         "verdict": "ERROR", "verdict_detail": "insufficient evidence"},
        {"id": "R4", "name": "n4", "section": "s", "command_executed": "c", "severity": "medium",
         "stdout": "o", "stderr": "", "command_source": "default",
         "executed": True, "verdict": "ADVISORY", "verdict_detail": "review"},
    ]
    llm_explanation = "RULE R1: ok.\nRULE R2: bad, fix it.\nRULE R3: evidence insufficient.\nRULE R4: review manually."
    generator.add_raw_audit_results(raw_results, llm_explanation)
    report_path = generator.generate_report()

    with open(report_path, "r", encoding="utf-8") as f:
        report_content = f.read()

    assert "## Executive Summary" in report_content
    assert "## Compliance Summary" in report_content
    assert "## Compliance Findings (deterministic)" in report_content
    assert "## LLM Explanation (informational; verdicts above are authoritative)" in report_content
    assert "## Raw Command Outputs (for detailed review)" in report_content
    # An ERROR rule means incomplete coverage: the score must not be shown.
    assert "N/A (1 rule(s) unassessed" in report_content
    assert "| Total Rules Audited  | 4" in report_content
    # Findings table is rendered in code from the deterministic verdicts
    assert "| ERROR | s | critical | R3 | n3 | c | insufficient evidence |" in report_content
    # Verdict recorded in the raw output section
    assert "**Verdict:** ERROR - insufficient evidence" in report_content
    assert "**Verdict:** PASS - ok" in report_content
    # Permission-denied evidence is surfaced in the report
    assert "Permission denied" in report_content
    # The LLM explanation is clearly marked as informational
    assert "RULE R2: bad, fix it." in report_content

def test_report_score_full_coverage(monkeypatch, tmp_path):
    """With full coverage the score is PASS / (PASS + FAIL)."""
    monkeypatch.chdir(tmp_path)
    generator = ReportGenerator(target_ip="203.0.113.6")
    raw_results = [
        {"id": f"R{i}", "name": f"n{i}", "section": "s", "command_executed": "c",
         "stdout": "o", "stderr": "", "command_source": "default",
         "executed": True, "verdict": verdict, "verdict_detail": "d"}
        for i, verdict in enumerate(["PASS", "FAIL", "PASS", "PASS"], start=1)
    ]
    generator.add_raw_audit_results(raw_results, "RULE R1: fine.")
    report_path = generator.generate_report()

    with open(report_path, "r", encoding="utf-8") as f:
        report_content = f.read()

    # 3 PASS / (3 PASS + 1 FAIL) = 75.00%, assessed 4 of 4
    assert "**75.00% (PASS / (PASS + FAIL), assessed 4 of 4)**" in report_content

def test_report_code_fence_survives_backticks(monkeypatch, tmp_path):
    """Stdout containing triple backticks must not break the Markdown fences."""
    monkeypatch.chdir(tmp_path)
    generator = ReportGenerator(target_ip="203.0.113.7")
    raw_results = [
        {"id": "R1", "name": "n1", "section": "s", "command_executed": "c",
         "stdout": "```yaml\nkey: value\n```", "stderr": "", "command_source": "default",
         "executed": True, "verdict": "PASS", "verdict_detail": "d"},
    ]
    generator.add_raw_audit_results(raw_results, "RULE R1: fine.")
    report_path = generator.generate_report()
    with open(report_path, "r", encoding="utf-8") as f:
        report_content = f.read()
    assert "````\n```yaml" in report_content

def test_real_policy_rules_all_have_registered_checks():
    """Every rule in the real policy.yaml has a registered deterministic check."""
    policy_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "policy.yaml"))
    with open(policy_path, "r", encoding="utf-8") as f:
        policy = yaml.safe_load(f)
    rules = policy.get("rules") or []
    assert rules, "policy.yaml must contain rules"
    for rule in rules:
        check = rule.get("check") or {}
        assert check.get("type") in REGISTERED_CHECKS, (
            f"Rule {rule.get('id')} has no registered deterministic check type; "
            "it would always be reported as ADVISORY"
        )

def test_real_policy_ids_and_sections_match_eur_lex():
    """
    Rule IDs and section labels must match Annex I of Regulation (EU) 2024/2847.
    Verified against the official OJ text on EUR-Lex (CELEX:32024R2847) on
    2026-12-05: Annex I has Part I with point (2) sub-points lettered (a)-(m)
    (there is no sub-point '2.1') and Part II with points (1)-(8).
    """
    policy_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "policy.yaml"))
    with open(policy_path, "r", encoding="utf-8") as f:
        policy = yaml.safe_load(f)
    rules = {rule["id"]: rule for rule in (policy.get("rules") or [])}

    expected = {
        "CRA-2.j-PORTS": "CRA Annex I Part I (2)(j) - Limit attack surfaces",
        "CRA-2.a-UNPATCHED": "CRA Annex I Part I (2)(a) - No known exploitable vulnerabilities",
        "CRA-2.d-PASSWORDS-ROOT-SSH": "CRA Annex I Part I (2)(d) - Protection from unauthorised access",
        "CRA-2.j-RUNNING-SERVICES": "CRA Annex I Part I (2)(j) - Limit attack surfaces",
        "CRA-2.a-KERNEL-VULNERABILITIES": "CRA Annex I Part I (2)(a) - No known exploitable vulnerabilities",
        "CRA-2.j-FIREWALL-STATUS": "CRA Annex I Part I (2)(j) - Limit attack surfaces",
    }
    assert set(rules) == set(expected), f"Rule IDs changed: {sorted(rules)}"
    for rule_id, section in expected.items():
        assert rules[rule_id]["section"] == section, (
            f"Section label for {rule_id} must match Annex I of Regulation (EU) 2024/2847"
        )

def test_scanner_revalidates_commands_at_execution_time(mock_scanner, mock_ssh_manager):
    """Defense in depth: a hand-built READY entry with a disallowed command never runs."""
    hand_built_plan = [{
        "id": "EVIL-RULE",
        "name": "Evil",
        "section": "test",
        "status": "READY",
        "command": "rm -rf /",
        "command_source": "hand-built",
        "mapping_id_used": "EVIL",
    }]
    results = mock_scanner.run_audit_commands(hand_built_plan)
    assert len(results) == 1
    assert results[0]["executed"] is False
    assert results[0]["execution_status"].startswith("BLOCKED AT EXECUTION")
    mock_ssh_manager.execute_command.assert_not_called()


# --- Test main.py (Integration/Flow) ---

def _ready_results_from_plan(plan, outputs):
    """Build scanner-style result entries with mocked stdout per rule id."""
    results = []
    for rule in plan:
        if rule['status'] != "READY":
            continue
        stdout, stderr, exit_code = outputs.get(rule['id'], ("", "", 0))
        results.append({
            **rule,
            "raw_output": f"STDOUT:\n{stdout}\nSTDERR:\n{stderr}",
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": exit_code,
            "command_executed": rule['command'],
            "command_source": rule.get('command_source', 'N/A'),
            "executed": True,
            "permission_error": "permission denied" in (stderr or "").lower(),
            "execution_status": "ERROR - PERMISSION DENIED" if "permission denied" in (stderr or "").lower() else "COMPLETED",
        })
    return results

def test_main_success_case_a(
    mock_env,
    mock_ssh_manager,
    mock_cra_engine,
    mock_scanner,
    mock_analyzer,
    mock_report_generator,
    monkeypatch,
    tmp_path,
    mock_ollama_chat,
    mock_os_path_exists
):
    """
    Case A (Success): mocked SSH + scanner + analyzer run and the analyzer
    receives results that include deterministic verdicts.
    """
    mock_ssh_manager_main_instance = mock.MagicMock()
    mock_cra_engine_main_instance = mock.MagicMock()
    mock_scanner_main_instance = mock.MagicMock()
    mock_analyzer_main_instance = mock.MagicMock()
    mock_report_generator_main_instance = mock.MagicMock()
    mock_ssh_manager_main_cls = mock.MagicMock(return_value=mock_ssh_manager_main_instance)

    monkeypatch.setattr('main.CRAEngine', mock.MagicMock(return_value=mock_cra_engine_main_instance))
    monkeypatch.setattr('main.Scanner', mock.MagicMock(return_value=mock_scanner_main_instance))
    monkeypatch.setattr('main.CRAAnalyzer', mock.MagicMock(return_value=mock_analyzer_main_instance))
    monkeypatch.setattr('main.ReportGenerator', mock.MagicMock(return_value=mock_report_generator_main_instance))
    monkeypatch.setattr('main.SSHManager', mock_ssh_manager_main_cls)
    monkeypatch.setattr('main.load_dotenv', lambda *args, **kwargs: None)

    ubuntu_os_info = {'id': 'ubuntu', 'id_like': ['debian'], 'platform': 'linux'}
    mock_ssh_manager_main_instance.get_remote_os_distribution.return_value = ubuntu_os_info
    mock_cra_engine_main_instance.get_execution_plan.return_value = mock_cra_engine.get_execution_plan(os_info=ubuntu_os_info)
    mock_scanner_main_instance.detect_platform.return_value = ubuntu_os_info

    outputs = {
        "CRA-2.j-PORTS": ("tcp   LISTEN     0      128    0.0.0.0:22                      0.0.0.0:*", "", 0),
        "CRA-2.a-UNPATCHED": ("Listing...", "", 0),
        "CRA-2.d-ROOT-SSH": ("PermitRootLogin no", "", 0),
        "CRA-2.j-FIREWALL": ("Status: active", "", 0),
        "CRA-2.c-SECURE-CONFIG": ("vm.swappiness = 60", "", 0),
    }
    mock_scanner_main_instance.run_audit_commands.return_value = _ready_results_from_plan(
        mock_cra_engine_main_instance.get_execution_plan.return_value, outputs
    )

    mock_analyzer_main_instance.analyze_output.return_value = "Mock LLM Analysis Markdown Table"
    mock_report_generator_main_instance.generate_report.return_value = str(tmp_path / "mock_report.md")

    with mock.patch('sys.stdout', new_callable=StringIO) as mock_stdout:
        with mock.patch('sys.stderr', new_callable=StringIO):
            main()

    # SSHManager is constructed for key/agent auth only: no password anywhere.
    mock_ssh_manager_main_cls.assert_called_once_with(
        hostname="192.168.1.100", username="testuser", port=22, key_filename=None
    )

    mock_cra_engine_main_instance.get_execution_plan.assert_called_once_with(os_info=ubuntu_os_info)
    mock_scanner_main_instance.detect_platform.assert_called_once()
    mock_scanner_main_instance.run_audit_commands.assert_called_once()

    mock_analyzer_main_instance.analyze_output.assert_called_once()
    called_json_arg = mock_analyzer_main_instance.analyze_output.call_args[0][0]
    assert isinstance(called_json_arg, str)
    audit_results_list = json.loads(called_json_arg)
    assert isinstance(audit_results_list, list)
    assert len(audit_results_list) > 0

    first_result = audit_results_list[0]
    for key in ("id", "name", "section", "raw_output", "stdout", "stderr",
                "command_executed", "command_source", "verdict", "verdict_detail"):
        assert key in first_result, f"Analyzer input must contain '{key}'"

    # The deterministic verdicts are attached before the LLM sees the data.
    verdicts = {r["id"]: r["verdict"] for r in audit_results_list}
    assert verdicts == {
        "CRA-2.j-PORTS": "PASS",
        "CRA-2.a-UNPATCHED": "PASS",
        "CRA-2.d-ROOT-SSH": "PASS",
        "CRA-2.j-FIREWALL": "PASS",
        "CRA-2.c-SECURE-CONFIG": "ADVISORY",
    }

    mock_report_generator_main_instance.add_raw_audit_results.assert_called_once()
    report_args = mock_report_generator_main_instance.add_raw_audit_results.call_args[0]
    assert report_args[1] == "Mock LLM Analysis Markdown Table"
    mock_report_generator_main_instance.generate_report.assert_called_once()

    assert "CRA-Checker: Cyber Resilience Act Audit Tool" in mock_stdout.getvalue()
    assert "DISCLAIMER: Preliminary assessment only. Not a legal CRA certification." in mock_stdout.getvalue()
    assert "SSH connection established successfully!" in mock_stdout.getvalue()
    assert "Analysis complete." in mock_stdout.getvalue()
    assert "Audit complete!" in mock_stdout.getvalue()

def test_main_missing_policy_file(mock_env, monkeypatch, mock_os_path_exists):
    """Test main() when policy.yaml is missing."""
    original_exists = os.path.exists
    monkeypatch.setattr('os.path.exists', lambda path: False if str(path).endswith('policy.yaml') else original_exists(path))
    monkeypatch.setattr('main.load_dotenv', lambda *args, **kwargs: None)
    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 1

def test_main_ssh_connection_failure(mock_env, mock_ssh_manager, monkeypatch, mock_os_path_exists):
    """Test main() handles SSH connection failure."""
    mock_ssh_manager_cls = mock.MagicMock(side_effect=Exception("Mock SSH Connection Error"))
    monkeypatch.setattr('main.SSHManager', mock_ssh_manager_cls)
    monkeypatch.setattr('main.load_dotenv', lambda *args, **kwargs: None)
    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 1

def test_main_no_applicable_rules(mock_env, mock_cra_engine, mock_ssh_manager, monkeypatch, mock_os_path_exists):
    """Test main() handles case where no applicable rules are found for a distro."""
    mock_ssh_manager.get_remote_os_distribution.return_value = {'id': 'nonexistent', 'id_like': [], 'platform': 'linux'}
    mock_cra_engine_main_instance = mock.MagicMock()
    mock_cra_engine_main_instance.get_execution_plan.return_value = []
    mock_ssh_manager_main_instance = mock.MagicMock()
    mock_ssh_manager_main_instance.get_remote_os_distribution.return_value = {'id': 'nonexistent', 'id_like': [], 'platform': 'linux'}
    monkeypatch.setattr('main.CRAEngine', mock.MagicMock(return_value=mock_cra_engine_main_instance))
    monkeypatch.setattr('main.SSHManager', mock.MagicMock(return_value=mock_ssh_manager_main_instance))
    monkeypatch.setattr('main.load_dotenv', lambda *args, **kwargs: None)
    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 1

def test_main_keyboard_interrupt(mock_env, mock_ssh_manager, mock_cra_engine, mock_scanner, monkeypatch, mock_os_path_exists):
    """Test main() handles KeyboardInterrupt during the audit process."""
    mock_ssh_manager_main_instance = mock.MagicMock()
    mock_cra_engine_main_instance = mock.MagicMock()
    mock_scanner_main_instance = mock.MagicMock()

    monkeypatch.setattr('main.SSHManager', mock.MagicMock(return_value=mock_ssh_manager_main_instance))
    monkeypatch.setattr('main.CRAEngine', mock.MagicMock(return_value=mock_cra_engine_main_instance))
    monkeypatch.setattr('main.Scanner', mock.MagicMock(return_value=mock_scanner_main_instance))
    monkeypatch.setattr('main.load_dotenv', lambda *args, **kwargs: None)

    ubuntu_os_info = {'id': 'ubuntu', 'id_like': ['debian'], 'platform': 'linux'}
    mock_ssh_manager_main_instance.get_remote_os_distribution.return_value = ubuntu_os_info
    mock_cra_engine_main_instance.get_execution_plan.return_value = mock_cra_engine.get_execution_plan(os_info=ubuntu_os_info)
    mock_scanner_main_instance.detect_platform.return_value = ubuntu_os_info
    mock_scanner_main_instance.run_audit_commands.side_effect = KeyboardInterrupt

    with mock.patch('sys.stdout', new_callable=StringIO):
        with pytest.raises(SystemExit) as excinfo:
            main()
    assert excinfo.value.code == 1

    mock_cra_engine_main_instance.get_execution_plan.assert_called_once()
    mock_scanner_main_instance.run_audit_commands.assert_called_once()

def test_full_mock_run_debian_scenario(
    mock_env,
    mock_ssh_manager,
    mock_cra_engine,
    mock_scanner,
    mock_analyzer,
    mock_report_generator,
    monkeypatch,
    tmp_path,
    mock_ollama_chat,
    mock_os_path_exists
):
    """
    Test Case: Simulate a Debian system, run a full mocked audit, and verify
    that the deterministic verdicts are computed and passed to the analyzer
    and the report generator.
    """
    mock_ssh_manager_main_instance = mock.MagicMock()
    mock_cra_engine_main_instance = mock.MagicMock()
    mock_scanner_main_instance = mock.MagicMock()
    mock_analyzer_main_instance = mock.MagicMock()
    mock_report_generator_main_instance = mock.MagicMock()

    monkeypatch.setattr('main.SSHManager', mock.MagicMock(return_value=mock_ssh_manager_main_instance))
    monkeypatch.setattr('main.CRAEngine', mock.MagicMock(return_value=mock_cra_engine_main_instance))
    monkeypatch.setattr('main.Scanner', mock.MagicMock(return_value=mock_scanner_main_instance))
    monkeypatch.setattr('main.CRAAnalyzer', mock.MagicMock(return_value=mock_analyzer_main_instance))
    monkeypatch.setattr('main.ReportGenerator', mock.MagicMock(return_value=mock_report_generator_main_instance))
    monkeypatch.setattr('main.load_dotenv', lambda *args, **kwargs: None)

    debian_os_info = {'id': 'debian', 'id_like': [], 'platform': 'linux'}
    mock_ssh_manager_main_instance.get_remote_os_distribution.return_value = debian_os_info
    mock_cra_engine_main_instance.get_execution_plan.return_value = mock_cra_engine.get_execution_plan(os_info=debian_os_info)
    mock_scanner_main_instance.detect_platform.return_value = debian_os_info

    outputs = {
        # CRA-2.j-PORTS: public listener on port 80 -> FAIL
        "CRA-2.j-PORTS": (
            "Netid State      Recv-Q Send-Q Local Address:Port               Peer Address:Port\n"
            "tcp   LISTEN     0      128    0.0.0.0:80                      0.0.0.0:*", "", 0
        ),
        # CRA-2.a-UNPATCHED: 3 upgradable packages -> FAIL
        "CRA-2.a-UNPATCHED": (
            "Listing...\n"
            "nginx/stable 1.18.0-0ubuntu1.1 amd64 [upgradable from: 1.18.0-0ubuntu1]\n"
            "apache2/stable 2.4.41-4ubuntu3 amd64 [upgradable from: 2.4.41-4ubuntu2]\n"
            "mysql-server/focal 8.0.21-0ubuntu0.20.04.4 amd64 [upgradable from: 8.0.21-0ubuntu0.20.04.3]", "", 0
        ),
        # CRA-2.d-ROOT-SSH: hardened -> PASS
        "CRA-2.d-ROOT-SSH": ("PermitRootLogin no", "", 0),
        # CRA-2.j-FIREWALL: inactive -> FAIL
        "CRA-2.j-FIREWALL": ("Status: inactive", "", 0),
        # CRA-2.c-SECURE-CONFIG: no check configured -> ADVISORY
        "CRA-2.c-SECURE-CONFIG": ("vm.swappiness = 60", "", 0),
    }
    mock_scanner_main_instance.run_audit_commands.return_value = _ready_results_from_plan(
        mock_cra_engine_main_instance.get_execution_plan.return_value, outputs
    )

    mock_analyzer_main_instance.analyze_output.return_value = "Mock LLM Analysis Markdown Table"
    mock_report_generator_main_instance.generate_report.return_value = str(tmp_path / "mock_report.md")

    with mock.patch('sys.stdout', new_callable=StringIO) as mock_stdout:
        with mock.patch('sys.stderr', new_callable=StringIO):
            main()

    mock_cra_engine_main_instance.get_execution_plan.assert_called_once()
    mock_scanner_main_instance.detect_platform.assert_called_once()
    mock_scanner_main_instance.run_audit_commands.assert_called_once()
    mock_analyzer_main_instance.analyze_output.assert_called_once()
    mock_report_generator_main_instance.add_raw_audit_results.assert_called_once()
    mock_report_generator_main_instance.generate_report.assert_called_once()

    # Deterministic verdicts computed by the evaluator inside main()
    report_args = mock_report_generator_main_instance.add_raw_audit_results.call_args[0]
    verdicts = {r["id"]: r["verdict"] for r in report_args[0]}
    assert verdicts == {
        "CRA-2.j-PORTS": "FAIL",
        "CRA-2.a-UNPATCHED": "FAIL",
        "CRA-2.d-ROOT-SSH": "PASS",
        "CRA-2.j-FIREWALL": "FAIL",
        "CRA-2.c-SECURE-CONFIG": "ADVISORY",
    }

    # The LLM sees the verdicts and the command sources
    analyzer_json = json.loads(mock_analyzer_main_instance.analyze_output.call_args[0][0])
    assert all("verdict" in entry for entry in analyzer_json)
    sources = {entry["id"]: entry["command_source"] for entry in analyzer_json}
    assert sources["CRA-2.j-PORTS"] == "distro_id: debian"
    assert sources["CRA-2.d-ROOT-SSH"] == "default"

    assert "Applying deterministic compliance checks..." in mock_stdout.getvalue()
    assert "Analysis complete." in mock_stdout.getvalue()

def test_full_mock_run_windows_scenario(
    mock_env,
    mock_ssh_manager,
    mock_cra_engine,
    mock_scanner,
    mock_analyzer,
    mock_report_generator,
    monkeypatch,
    tmp_path,
    mock_ollama_chat,
    mock_os_path_exists
):
    """
    Test Case: Simulate a Windows system, run a full mocked audit, and verify
    platform-specific command selection and verdict computation.
    """
    mock_ssh_manager_main_instance = mock.MagicMock()
    mock_cra_engine_main_instance = mock.MagicMock()
    mock_scanner_main_instance = mock.MagicMock()
    mock_analyzer_main_instance = mock.MagicMock()
    mock_report_generator_main_instance = mock.MagicMock()

    monkeypatch.setattr('main.SSHManager', mock.MagicMock(return_value=mock_ssh_manager_main_instance))
    monkeypatch.setattr('main.CRAEngine', mock.MagicMock(return_value=mock_cra_engine_main_instance))
    monkeypatch.setattr('main.Scanner', mock.MagicMock(return_value=mock_scanner_main_instance))
    monkeypatch.setattr('main.CRAAnalyzer', mock.MagicMock(return_value=mock_analyzer_main_instance))
    monkeypatch.setattr('main.ReportGenerator', mock.MagicMock(return_value=mock_report_generator_main_instance))
    monkeypatch.setattr('main.load_dotenv', lambda *args, **kwargs: None)

    windows_os_info = {'id': 'default', 'id_like': [], 'platform': 'windows'}
    mock_ssh_manager_main_instance.get_remote_os_distribution.return_value = windows_os_info
    mock_cra_engine_main_instance.get_execution_plan.return_value = mock_cra_engine.get_execution_plan(os_info=windows_os_info)
    mock_scanner_main_instance.detect_platform.return_value = windows_os_info

    outputs = {
        # CRA-2.j-PORTS: netstat-style output -> ADVISORY (unrecognized format)
        "CRA-2.j-PORTS": (
            "Active Connections\n"
            "  Proto Local Address          Foreign Address        State\n"
            "  TCP   0.0.0.0:80             0.0.0.0:0              LISTENING", "", 0
        ),
        # CRA-2.d-ROOT-SSH: default probe output -> PASS
        "CRA-2.d-ROOT-SSH": ("PermitRootLogin no", "", 0),
        # CRA-2.c-SECURE-CONFIG: default command -> ADVISORY (no check)
        "CRA-2.c-SECURE-CONFIG": ("Contents of sysctl.conf (simulated)", "", 0),
        # CRA-2.j-FIREWALL: netsh reports all profiles ON -> PASS
        "CRA-2.j-FIREWALL": (
            "Firewall Policy Profile Settings:\n"
            "Profile: Domain,Public,Private\n"
            "  State                                 ON", "", 0
        ),
    }
    mock_scanner_main_instance.run_audit_commands.return_value = _ready_results_from_plan(
        mock_cra_engine_main_instance.get_execution_plan.return_value, outputs
    )

    mock_analyzer_main_instance.analyze_output.return_value = "Mock LLM Analysis Markdown Table"
    mock_report_generator_main_instance.generate_report.return_value = str(tmp_path / "mock_report.md")

    with mock.patch('sys.stdout', new_callable=StringIO) as mock_stdout:
        with mock.patch('sys.stderr', new_callable=StringIO):
            main()

    mock_cra_engine_main_instance.get_execution_plan.assert_called_once()
    mock_scanner_main_instance.detect_platform.assert_called_once()
    mock_scanner_main_instance.run_audit_commands.assert_called_once()
    mock_analyzer_main_instance.analyze_output.assert_called_once()
    mock_report_generator_main_instance.add_raw_audit_results.assert_called_once()
    mock_report_generator_main_instance.generate_report.assert_called_once()

    assert "Detected Remote Platform: windows" in mock_stdout.getvalue()

    # Windows-specific command selection and verdicts
    report_args = mock_report_generator_main_instance.add_raw_audit_results.call_args[0]
    results_by_id = {r["id"]: r for r in report_args[0]}
    firewall_result = results_by_id["CRA-2.j-FIREWALL"]
    assert firewall_result["command"] == "netsh advfirewall show allprofiles"
    assert firewall_result["command_source"] == "platform: windows"
    assert firewall_result["verdict"] == "PASS"

    verdicts = {r["id"]: r["verdict"] for r in report_args[0]}
    assert verdicts == {
        "CRA-2.j-PORTS": "ADVISORY",
        "CRA-2.d-ROOT-SSH": "PASS",
        "CRA-2.c-SECURE-CONFIG": "ADVISORY",
        "CRA-2.j-FIREWALL": "PASS",
    }
