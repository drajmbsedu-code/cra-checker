# CRA-Checker

CRA-Checker is a Python-based command-line tool designed to audit a remote Linux server for compliance with select requirements of the EU's Cyber Resilience Act (CRA) Annex I. It uses a local Ollama instance to analyze system data, ensuring all analysis is performed locally without sending data to external services.

## Features

-   **Local-First Analysis:** Uses a local Ollama LLM instance for privacy-focused compliance analysis.
-   **SSH-Based Auditing:** Securely connects to remote Linux servers to gather system information.
-   **Targeted CRA Audits:** Checks for specific, high-impact vulnerabilities based on CRA Annex I.
-   **Automated Reporting:** Generates a clean Markdown report summarizing findings and remediation advice.
-   **Rich CLI Interface:** Provides a user-friendly terminal dashboard during operation.

## Requirements

-   Python 3.6+
-   An SSH user on the target Linux machine with `sudo` privileges.
-   A running local Ollama instance (http://localhost:11434).
-   The `ollama` executable in your system's PATH.

## Setup

1.  **Clone the repository:**
    ```bash
    git clone <repository-url>
    cd cra-checker
    ```

2.  **Configure the Environment:**
    Copy the example environment file and fill in your target server's details.
    ```bash
    cp .env.example .env
    ```
    Edit `.env` with your `REMOTE_IP`, `SSH_USER`, `SSH_PASS`, and optionally, the `OLLAMA_MODEL`.

3.  **Build the environment:**
    The `build.sh` script automates the setup process. It creates a Python virtual environment, installs dependencies, and performs necessary checks.
    ```bash
    chmod +x build.sh
    ./build.sh
    ```
    To start with a fresh virtual environment, use the `clean` option:
    ```bash
    ./build.sh clean
    ```

## Usage

1.  **Start the SSH service on the target (if required):**
    For WSL targets, you may need to manually start the SSH server:
    ```bash
    sudo service ssh start
    ```

2.  **Run the Audit:**
    The `run.sh` script activates the environment and executes the main application.
    ```bash
    chmod +x run.sh
    ./run.sh
    ```
    The script will verify the `.env` file and Ollama service before running the audit. A report file named `CRA_Audit_[IP]_[Date].md` will be generated in the project root.

## The "Strict Auditor" Logic

The core of this tool's analysis is a specialized prompt sent to the local LLM. The prompt instructs the model to act as a compliance auditor with the following strict rules:
1.  **Cite the specific CRA Annex I section** for every finding.
2.  Mark risky configurations as **NON-COMPLIANT** and provide clear remediation steps.
3.  **Only use the provided command output**; do not invent data.
4.  Output the final result as a **Markdown table**.

## Disclaimer

This tool is intended for educational and illustrative purposes only. It provides a baseline check against a *subset* of the CRA's requirements and is not a substitute for a comprehensive, professional security audit. The generated reports should be reviewed and verified by qualified security personnel.
