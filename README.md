# CRA-Checker

CRA-Checker is a Python command-line tool that audits a remote Linux server over SSH against a selected subset of the EU Cyber Resilience Act (Regulation (EU) 2024/2847) Annex I requirements. It runs a fixed set of read-only commands, applies deterministic pass/fail checks to their output, and uses a local Ollama model only to explain the results in plain language. No data leaves your machine.

**This is a partial check, not CRA certification.** The tool covers a handful of Annex I requirements on one server. Compliance with the CRA involves far more: product-level risk assessment, technical documentation, vulnerability handling processes, and conformity assessment. A passing report here means only that these specific probes found nothing to flag. See the [Disclaimer](#disclaimer).

A generated example report from mocked data is in [`docs/sample_report.md`](docs/sample_report.md).

## How it works

1. Connects to the target over SSH using **key or agent authentication only**.
2. Detects the remote OS and builds an execution plan from `policy.yaml` + `commands.yaml`.
3. Every planned command is validated against a **read-only allowlist** (`CommandValidator` in `audit_logic.py`). Commands that are not allowlisted are blocked and never executed.
4. Runs only `READY` rules and captures stdout, stderr and exit codes. Rules that were skipped or blocked are recorded, never executed.
5. `evaluator.py` assigns a deterministic verdict per rule: `PASS`, `FAIL`, `ERROR` (evidence insufficient, e.g. a permission denied) or `ADVISORY` (no objective pass/fail criterion). A permission error can never produce `PASS`.
6. The Ollama model explains each verdict and proposes remediations. It cannot change the verdict, and the Resilience Score is computed from the deterministic verdicts only.

## Requirements

- Python 3.9+ (a `.venv` is created by the setup script)
- An SSH user on the target Linux machine (no root required, but some probes need elevated privileges to see all data; rules that cannot collect data are reported as `ERROR`, never as compliant)
- A running local Ollama instance (http://localhost:11434) with the model named in `OLLAMA_MODEL`

## Setup

1. **Clone the repository:**
    ```bash
    git clone <repository-url>
    cd cra-checker
    ```

2. **Configure the environment:**
    ```bash
    cp .env.example .env
    ```
    Edit `.env`:
    ```
    REMOTE_IP=192.168.1.50
    REMOTE_PORT=22
    SSH_USER=audit
    SSH_KEY_FILE=
    OLLAMA_MODEL=llama3.2
    ```
    `SSH_KEY_FILE` is optional; leave it empty to use your SSH agent and the default keys in `~/.ssh`. There is no password setting: password authentication is intentionally not supported, so no credentials are stored in `.env`.

3. **Set up SSH key authentication** (from your workstation):
    ```bash
    ssh-keygen -t ed25519                 # if you do not have a key yet
    ssh-copy-id audit@192.168.1.50        # or append your public key to ~/.ssh/authorized_keys on the target
    ssh -o BatchMode=yes audit@192.168.1.50 hostname   # must work without a password prompt
    ```
    On Windows, `ssh-copy-id` is not available; append the contents of `~/.ssh/id_ed25519.pub` to the target's `~/.ssh/authorized_keys` manually (or via `type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh audit@192.168.1.50 "cat >> ~/.ssh/authorized_keys"`).

4. **Register the target host key in known_hosts.** CRA-Checker rejects unknown host keys (`paramiko.RejectPolicy`); it will not connect to a host on first contact. Register the key beforehand so the connection is verified against it:
    ```bash
    ssh-keyscan -p 22 192.168.1.50 >> ~/.ssh/known_hosts
    ```
    Verify the fingerprint out of band (for example on the target: `ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub`) before trusting it. `paramiko` reads the same `~/.ssh/known_hosts` file that OpenSSH uses.

5. **Build the environment:**
    ```bash
    ./build.sh
    ```
    This creates `.venv`, installs dependencies from `requirements.txt` and checks for the Ollama executable. Use `./build.sh clean` to start over.

## Usage

1. **Start the SSH service on the target (if required):**
    ```bash
    sudo service ssh start
    ```

2. **Run the audit:**
    ```bash
    ./run.sh
    ```
    The script verifies the `.env` file and the Ollama service, then runs the audit. A report named `CRA_Audit_[IP]_[Date].md` is written to the project root, and a command/audit trace to `.audit_trace.log` (both are gitignored).

3. **Run the tests:**
    ```bash
    ./unit_test.sh
    ```
    or directly: `.venv/Scripts/python -m pytest tests/ -v` (Windows) / `.venv/bin/python -m pytest tests/ -v` (Linux). Tests use mocks only and never open an SSH connection. A GitHub Actions workflow runs the same suite on every push and pull request.

## Adding or changing probe commands

Probe commands live in `commands.yaml`; every command must also be an exact member of `CommandValidator.ALLOWED_COMMANDS` in `audit_logic.py`. A command that is not in the allowlist is blocked (fail closed), and its rule is reported as blocked rather than executed. To add a new probe, add it to both files, keep it strictly read-only, and add or extend a deterministic check for it in `policy.yaml` (`check: type: ...`) and `evaluator.py`.

Deterministic check types: `listening_ports`, `upgradable_packages`, `root_ssh_hardening`, `running_services`, `kernel_version`, `firewall_state`.

## The analysis logic

The compliance verdict is deterministic. Each rule in `policy.yaml` carries a `check` configuration; `evaluator.py` parses the command output and assigns the verdict. The LLM prompt (`analyzer.py`) asks the model for a one-line explanation per rule; the report renders the verdict columns itself in code, so the model cannot change them, and for `ERROR` results it must state that the evidence is insufficient rather than imply compliance. The Resilience Score in the report is `PASS / (PASS + FAIL)` and is only shown when every rule was assessed; if any rule ended in `ERROR` or was not executed, the score is reported as `N/A` instead of hiding the gap.

## Disclaimer

This tool is intended for educational and illustrative purposes only. It performs a partial check against a subset of CRA Annex I requirements and is not a certification, an audit, or legal advice. A clean report does not mean a product or system is CRA-compliant. Reports should be reviewed by qualified security personnel.
