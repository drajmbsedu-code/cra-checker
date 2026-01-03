#!/bin/bash

# Exit immediately if a command exits with a non-zero status.
set -e
# Treat unset variables as an error when substituting.
set -u

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') - $1"
}

log "Starting CRA-Checker Unit Tests..."

# Check for and activate virtual environment
if [ -f ".venv/Scripts/activate" ]; then
    log "Activating virtual environment (.venv/Scripts/activate)..."
    . .venv/Scripts/activate
elif [ -f ".venv/bin/activate" ]; then
    log "Activating virtual environment (.venv/bin/activate)..."
    . .venv/bin/activate
else
    log "Error: Virtual environment activation script not found in .venv/Scripts/ or .venv/bin/."
    log "Please ensure the virtual environment is set up (run build.sh first)."
    exit 1
fi

log "Virtual environment activated."

# Install dependencies (including pytest and pytest-mock)
log "Installing/updating Python dependencies from requirements.txt..."
pip install -r requirements.txt
log "Python dependencies installed."

# Run pytest tests
log "Running pytest tests..."
# Use python -m pytest to ensure the pytest from the activated venv is used
python -m pytest tests/test_engine.py

log "All unit tests completed successfully!"
