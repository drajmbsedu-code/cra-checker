#!/bin/bash
# run.sh
# This script runs the CRA-Checker application.
# It is designed to be executed in Git Bash or other POSIX-compliant shells.

set -e # Exit immediately if a command exits with a non-zero status.
set -u # Treat unset variables as an error.

# --- Helper functions ---
log() {
    echo "$1"
}

# --- Virtual environment activation ---
log "Activating virtual environment..."
# Check for common activation scripts based on OS
if [ -f ".venv/bin/activate" ]; then
    VENV_ACTIVATE_SCRIPT=".venv/bin/activate"
elif [ -f ".venv/Scripts/activate" ]; then # For Windows Git Bash
    VENV_ACTIVATE_SCRIPT=".venv/Scripts/activate"
else
    log "Error: Could not find activation script in .venv/bin or .venv/Scripts. Please ensure the build script was run successfully."
    exit 1
fi

source "$VENV_ACTIVATE_SCRIPT"
log "Virtual environment activated."

# --- Check for .env file ---
if [ ! -f ".env" ]; then
    log "Error: '.env' file not found. Please create one based on '.env.example'."
    exit 1
fi
log ".env file found."

# --- Check for policy.yaml file ---
if [ ! -f "policy.yaml" ]; then
    log "Error: 'policy.yaml' file not found. Please ensure it exists in the project root."
    exit 1
fi
log "policy.yaml file found."

# --- Check for commands.yaml file ---
if [ ! -f "commands.yaml" ]; then
    log "Error: 'commands.yaml' file not found. Please ensure it exists in the project root."
    exit 1
fi
log "commands.yaml file found."

# --- Check if Ollama service is running ---
log "Checking if Ollama service is running at http://localhost:11434..."
if command -v curl &> /dev/null; then
    # Use curl for checking Ollama status
    OLLAMA_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -m 5 "http://localhost:11434")
    if [ "$OLLAMA_STATUS" -eq 200 ]; then
        log "Ollama service is running."
    else
        log "Warning: Ollama service at http://localhost:11434 did not return HTTP 200. Status code: $OLLAMA_STATUS. Please ensure Ollama is running correctly."
        # Not exiting here, but warning.
    fi
else
    log "Warning: 'curl' command not found. Cannot check Ollama service status automatically. Please ensure Ollama is installed and running manually."
fi


# --- Execute main.py ---
log "Executing CRA-Checker..."
# Pass all remaining arguments to the Python script
python main.py "$@"

# --- WSL Integration Reminder ---
# For WSL targets, the SSH service (sudo service ssh start) must be running inside the WSL instance.