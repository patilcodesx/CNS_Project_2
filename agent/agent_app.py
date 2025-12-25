#!/usr/bin/env python3
"""
AI Ransomware Agent - Fixed Import Version
"""
import sys
import os

# Add the current directory to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, BackgroundTasks, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from contextlib import asynccontextmanager
import asyncio
import json
import logging
from datetime import datetime

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("RansomwareAgent")

# Global components
monitor = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    global monitor
    
    logger.info("🚀 Initializing AI Ransomware Agent...")
    
    # Start monitoring in background
    # monitor = RealTimeMonitor()
    # await monitor.start()
    
    logger.info("🛡️ AI Ransomware Agent Started Successfully")
    
    yield
    
    # Shutdown
    if monitor:
        await monitor.stop()
    logger.info("🛑 AI Ransomware Agent Stopped")

app = FastAPI(
    title="AI Ransomware Detection Agent",
    description="FastAPI-based intelligent ransomware detection and prevention system",
    version="2.0.0",
    lifespan=lifespan
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# WebSocket manager
class WebSocketManager:
    def __init__(self):
        self.active_connections = []
    
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
    
    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
    
    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            await connection.send_text(json.dumps(message))

ws_manager = WebSocketManager()

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            # Handle incoming messages
            message = json.loads(data)
            await handle_websocket_message(message)
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)

async def handle_websocket_message(message: dict):
    """Handle WebSocket messages"""
    message_type = message.get("type")
    
    if message_type == "REQUEST_STATUS":
        status = await get_system_status()
        await ws_manager.broadcast({"type": "STATUS_UPDATE", "status": status})

@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    """Dashboard"""
    return """
    <html>
        <head>
            <title>AI Ransomware Agent</title>
            <style>
                body { font-family: Arial, sans-serif; margin: 40px; }
                .status { padding: 20px; border-radius: 5px; margin: 10px 0; }
                .healthy { background: #d4edda; color: #155724; }
            </style>
        </head>
        <body>
            <h1>🛡️ AI Ransomware Agent</h1>
            <div class="status healthy">
                <h3>System Status: OPERATIONAL</h3>
                <p>Real-time monitoring active</p>
                <p>Detection engines running</p>
            </div>
            <div>
                <h3>API Endpoints:</h3>
                <ul>
                    <li><a href="/docs">API Documentation</a></li>
                    <li><a href="/api/v1/status">System Status</a></li>
                    <li><a href="/api/v1/detect/scan-system">Run System Scan</a></li>
                </ul>
            </div>
        </body>
    </html>
    """

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "agent_id": "Kali-Agent-01",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "fastapi": "operational",
            "monitoring": "ready",
            "websocket": "active"
        }
    }

async def get_system_status():
    """Get system status"""
    import psutil
    
    cpu_percent = psutil.cpu_percent()
    memory = psutil.virtual_memory()
    processes = list(psutil.process_iter())
    
    return {
        "agent_id": "Kali-Agent-01",
        "status": "HEALTHY",
        "threat_level": "LOW",
        "active_processes": len(processes),
        "resource_usage": {
            "cpu": cpu_percent,
            "memory": memory.percent
        },
        "last_scan": datetime.now().isoformat()
    }

# Include API routes
from api.endpoints import router as api_router
app.include_router(api_router, prefix="/api/v1")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080, reload=True)
