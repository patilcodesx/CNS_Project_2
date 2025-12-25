#!/bin/bash

echo "🛡️ Starting AI Ransomware Agent..."

# Get the directory of this script
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$SCRIPT_DIR"

# Check if virtual environment exists
if [ ! -d "cns-env" ]; then
    echo "❌ Virtual environment not found. Creating..."
    python3 -m venv cns-env
    source cns-env/bin/activate
    pip install -r requirements.txt
else
    source cns-env/bin/activate
fi

# Create necessary directories
mkdir -p agent/data/logs
mkdir -p agent/data/backups
mkdir -p agent/data/models

# Start the agent
echo "🚀 Starting FastAPI agent server..."
python agent/agent_app.py
