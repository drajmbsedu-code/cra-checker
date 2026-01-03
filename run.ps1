# run.ps1
# This script runs the CRA-Checker application.
# It is designed to be executed in PowerShell.

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# --- Helper functions ---
function Log {
    param([string]$Message)
    Write-Host $Message
}

# --- Virtual environment activation ---
Log "Activating virtual environment..."
$venvActivateScript = Join-Path (Get-Item ".venv").FullName "Scripts\Activate.ps1"
if (Test-Path -Path $venvActivateScript) {
    . $venvActivateScript
} else {
    Log "Error: Could not find activation script at $venvActivateScript. Please ensure the build script was run successfully."
    exit 1
}
Log "Virtual environment activated."

# --- Check for .env file ---
if (-not (Test-Path -Path ".env" -PathType Leaf)) {
    Log "Error: '.env' file not found. Please create one based on '.env.example'."
    exit 1
}
Log ".env file found."

# --- Check if Ollama service is running ---
Log "Checking if Ollama service is running at http://localhost:11434..."
try {
    $ollamaStatus = Invoke-RestMethod -Uri "http://localhost:11434" -Method Get -TimeoutSec 5
    if ($ollamaStatus -match "Ollama is running") {
        Log "Ollama service is running."
    } else {
        Log "Warning: Ollama service at http://localhost:11434 did not return expected status. Response: $($ollamaStatus | Out-String). Please ensure Ollama is running correctly."
        # Not exiting here, but warning. User might still want to proceed if Ollama is partially responsive.
    }
} catch {
    Log "Error: Could not connect to Ollama service at http://localhost:11434. Please ensure Ollama is installed and running."
    Log "Details: $($_.Exception.Message)"
    exit 1
}

# --- Execute main.py ---
Log "Executing CRA-Checker..."
# Pass all remaining arguments to the Python script
python main.py @args

# --- WSL Integration Reminder ---
# For WSL targets, the SSH service (sudo service ssh start) must be running inside the WSL instance.
