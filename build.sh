#!/bin/bash
# build.sh
# This script sets up the CRA-Checker build environment.
# It is designed to be executed in Git Bash or other POSIX-compliant shells.

set -e # Exit immediately if a command exits with a non-zero status.
set -u # Treat unset variables as an error.

# --- Default settings ---
VERBOSE=false
CLEAN=false

# --- Helper functions ---
log() {
    echo "$1"
}

log_verbose() {
    if $VERBOSE; then
        echo "VERBOSE: $1"
    fi
}

# --- Argument parsing ---
for arg in "$@"; do
    case $arg in
        "clean")
            CLEAN=true
            ;;
        "-v"|"--verbose")
            VERBOSE=true
            ;;
        *)
            log "Unknown argument: $arg"
            exit 1
            ;;
    esac
done

log "--- Setting up CRA-Checker build environment ---"

# --- Clean up if requested ---
if $CLEAN; then
    if [ -d ".venv" ]; then
        log "Clean flag detected. Removing existing virtual environment..."
        rm -rf ".venv"
        log "Virtual environment removed."
    else
        log "Clean flag detected, but no virtual environment found to remove."
    fi
    log "Clean operation complete. Exiting."
    exit 0
fi

# --- Prerequisite checks ---
log_verbose "Checking for Python 3..."
if ! command -v python &> /dev/null; then
    log "Error: Python is not installed or not in PATH. Please install Python 3.x and ensure it's accessible."
    exit 1
fi
# Check if `python` command maps to Python 3
PYTHON_MAJOR_VERSION=$(python -c "import sys; print(sys.version_info.major)")
if [ "$PYTHON_MAJOR_VERSION" -ne 3 ]; then
    log "Error: 'python' command does not map to Python 3. Please ensure Python 3 is your default or use 'python3' if available."
    exit 1
fi
log "Python 3 found."

log_verbose "Checking for pip..."
if ! command -v pip &> /dev/null; then
    log "Error: pip is not installed or not in PATH. Please install pip."
    exit 1
fi
log "pip found."

# --- Virtual environment creation ---
if [ ! -d ".venv" ]; then
    log "Creating Python virtual environment..."
    python -m venv .venv
    log_verbose "Virtual environment created at ./.venv"
else
    log "Virtual environment already exists. Use 'clean' argument to recreate."
fi

# --- Virtual environment activation ---
log "Activating virtual environment..."
# Check for common activation scripts based on OS
if [ -f ".venv/bin/activate" ]; then
    VENV_ACTIVATE_SCRIPT=".venv/bin/activate"
elif [ -f ".venv/Scripts/activate" ]; then # For Windows Git Bash
    VENV_ACTIVATE_SCRIPT=".venv/Scripts/activate"
else
    log "Error: Could not find activation script in .venv/bin or .venv/Scripts. Please check your virtual environment."
    exit 1
fi

log_verbose "Activating using $VENV_ACTIVATE_SCRIPT"
source "$VENV_ACTIVATE_SCRIPT"
log_verbose "Virtual environment activated."

# --- Pip upgrade ---
log "Checking and upgrading pip..."
python -m pip install --upgrade pip
log "Pip check and upgrade complete."

# --- Dependency installation ---
log "Installing dependencies from requirements.txt..."
pip install -r requirements.txt
log_verbose "Dependencies installed."

# --- Ollama check ---
log_verbose "Checking for Ollama executable..."
if ! command -v ollama &> /dev/null; then
    log "Warning: 'ollama' executable not found in PATH. Make sure Ollama is installed and running."
fi
log "Ollama check complete."

log "--- Build setup complete. ---"