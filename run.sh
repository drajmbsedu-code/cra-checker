#!/bin/bash
set -e

# For WSL targets, ensure the SSH service is running inside the WSL instance.
# You can start it with: sudo service ssh start

echo "--- Running CRA-Checker ---"

# Activate the virtual environment
if [ -f ".venv/bin/activate" ]; then
    source .venv/bin/activate
elif [ -f ".venv/Scripts/activate" ]; then
    source .venv/Scripts/activate
else
    echo "Error: Virtual environment not found. Please run build.sh first."
    exit 1
fi
echo "Virtual environment activated."

# Check if .env file exists
if [ ! -f ".env" ]; then
    echo "Error: .env file not found. Please create one from .env.example."
    exit 1
fi
echo ".env file found."

# Check if Ollama service is running
if ! curl -s http://localhost:11434 > /dev/null; then
    echo "Error: Ollama service is not running or not reachable at http://localhost:11434."
    exit 1
fi
echo "Ollama service is running."

# Execute the main script
echo "Executing main.py..."
python main.py "$@"
