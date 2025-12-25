#!/bin/bash

echo "🛡️ Starting AI Ransomware Agent..."

cd ~/cns-ai-ransomware-agent

# Activate virtual environment
source cns-env/bin/activate

# Kill any existing processes
pkill -f "python simple_agent" || true
pkill -f "uvicorn" || true

# Wait a moment
sleep 2

# Start the agent
echo "🚀 Starting FastAPI server..."
python simple_agent_fixed.py &

# Wait for server to start
echo "⏳ Waiting for server to start..."
sleep 5

# Check if server is running
if curl -s http://localhost:8080/health > /dev/null; then
    echo "✅ Server is running successfully!"
    echo "🌐 Dashboard: http://localhost:8080"
    echo "📚 API Docs: http://localhost:8080/docs"
    echo "📋 Access the admin console in another terminal with:"
    echo "   python monitoring_dashboard/admin_console.py"
else
    echo "❌ Server failed to start. Check agent.log for details."
    tail -20 agent.log
fi
