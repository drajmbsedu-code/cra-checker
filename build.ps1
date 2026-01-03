# build.ps1
# This script sets up the CRA-Checker build environment.
# It is designed to be executed in PowerShell.

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# --- Default settings ---
$VERBOSE = $false
$CLEAN = $false

# --- Helper functions ---
function Log {
    param([string]$Message)
    Write-Host $Message
}

function Log-Verbose {
    param([string]$Message)
    if ($VERBOSE) {
        Write-Host "VERBOSE: $Message"
    }
}

# --- Argument parsing ---
foreach ($arg in $args) {
    switch ($arg) {
        "clean" { $CLEAN = $true }
        "-v" { $VERBOSE = $true }
        "--verbose" { $VERBOSE = $true }
        default {
            Log "Unknown argument: $arg"
            exit 1
        }
    }
}

Log "--- Setting up CRA-Checker build environment ---"

# --- Clean up if requested ---
if ($CLEAN) {
    if (Test-Path -Path ".venv" -PathType Container) {
        Log "Clean flag detected. Removing existing virtual environment..."
        Remove-Item -Recurse -Force ".venv"
        Log "Virtual environment removed."
    } else {
        Log "Clean flag detected, but no virtual environment found to remove."
    }
    Log "Clean operation complete. Exiting."
    exit 0
}

# --- Prerequisite checks ---
Log-Verbose "Checking for Python 3..."
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Log "Error: Python is not installed or not in PATH. Please install Python 3.x and ensure it's accessible."
    exit 1
}
# Check if `python` command maps to Python 3
$pythonVersion = (python -c "import sys; print(sys.version_info.major)")
if ($pythonVersion -ne 3) {
    Log "Error: 'python' command does not map to Python 3. Please ensure Python 3 is your default or use 'python3' if available."
    exit 1
}
Log "Python 3 found."

Log-Verbose "Checking for pip..."
if (-not (Get-Command pip -ErrorAction SilentlyContinue)) {
    Log "Error: pip is not installed or not in PATH. Please install pip."
    exit 1
}
Log "pip found."


# --- Virtual environment creation ---
if (-not (Test-Path -Path ".venv" -PathType Container)) {
    Log "Creating Python virtual environment..."
    python -m venv .venv
    Log-Verbose "Virtual environment created at .\.venv"
} else {
    Log "Virtual environment already exists. Use 'clean' argument to recreate."
}

# --- Virtual environment activation ---
Log "Activating virtual environment..."
$venvActivateScript = Join-Path (Get-Item ".venv").FullName "Scripts\Activate.ps1"
if (Test-Path -Path $venvActivateScript) {
    Log-Verbose "Activating using $venvActivateScript"
    # The '. .\[path]\to\activate.ps1' syntax is for sourcing in PowerShell
    . $venvActivateScript
} else {
    Log "Error: Could not find activation script at $venvActivateScript. Please check your virtual environment."
    exit 1
}
Log-Verbose "Virtual environment activated."

# --- Dependency installation ---
Log "Installing dependencies from requirements.txt..."
pip install -r requirements.txt
Log-Verbose "Dependencies installed."

# --- Ollama check ---
Log-Verbose "Checking for Ollama executable..."
if (-not (Get-Command ollama -ErrorAction SilentlyContinue)) {
    Log "Warning: 'ollama' executable not found in PATH. Make sure Ollama is installed and running."
}
Log "Ollama check complete."

Log "--- Build setup complete. ---"
