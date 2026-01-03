#!/bin/bash
set -e

# --- Default settings ---
VERBOSE=false
CLEAN=false

# --- Helper functions ---
log() {
    echo "$@"
}

log_verbose() {
    if [ "$VERBOSE" = true ]; then
        echo "VERBOSE: $@"
    fi
}

# --- Argument parsing ---
for arg in "$@"
do
    case $arg in
        clean)
        CLEAN=true
        shift
        ;;
        -v|--verbose)
        VERBOSE=true
        shift
        ;;
    esac
done

log "--- Setting up CRA-Checker build environment ---"

# --- Clean up if requested ---
if [ "$CLEAN" = true ]; then
    if [ -d ".venv" ]; then
        log "Clean flag detected. Removing existing virtual environment..."
        rm -rf .venv
        log "Virtual environment removed."
    else
        log "Clean flag detected, but no virtual environment found to remove."
    fi
    log "Clean operation complete. Exiting."
    exit 0
fi

# --- Prerequisite checks ---
log_verbose "Checking for Python 3..."
if ! command -v python3 &> /dev/null
then
    log "Error: python3 is not installed. Please install Python 3."
    exit 1
fi
log "Python 3 found."

log_verbose "Checking for pip..."
if ! command -v pip3 &> /dev/null
then
    if ! command -v pip &> /dev/null; then
        log "Error: pip is not installed. Please install pip for Python 3."
        exit 1
    fi
fi
log "pip found."


# --- Virtual environment creation ---
if [ ! -d ".venv" ]; then
    log "Creating Python virtual environment..."
    python3 -m venv .venv
    log_verbose "Virtual environment created at ./.venv"
else
    log "Virtual environment already exists. Use 'clean' argument to recreate."
fi

# --- Virtual environment activation ---
log "Activating virtual environment..."
if [ -f ".venv/bin/activate" ]; then
    log_verbose "Activating using .venv/bin/activate"
    source .venv/bin/activate
elif [ -f ".venv/Scripts/activate" ]; then
    log_verbose "Activating using .venv/Scripts/activate"
    source .venv/Scripts/activate
else
    log "Error: Could not find activation script. Please check your virtual environment."
    exit 1
fi
log_verbose "Virtual environment activated."

# --- Dependency installation ---
log "Installing dependencies from requirements.txt..."
pip install -r requirements.txt
log_verbose "Dependencies installed."

# --- Ollama check ---
log_verbose "Checking for Ollama executable..."
if ! command -v ollama &> /dev/null
then
    log "Warning: 'ollama' executable not found in PATH. Make sure Ollama is installed and running."
fi
log "Ollama check complete."

log "--- Build setup complete. ---"
