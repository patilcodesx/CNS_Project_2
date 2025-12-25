#!/usr/bin/env python3
"""
Simple AI Ransomware Agent - Fixed Server Version
"""
from fastapi import FastAPI
import uvicorn
import psutil
import logging
from datetime import datetime

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("RansomwareAgent")

app = FastAPI(title="AI Ransomware Agent", version="2.0.0")

@app.get("/")
async def root():
    return {
        "message": "🛡️ AI Ransomware Agent is Running!",
        "status": "operational",
        "version": "2.0.0"
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "fastapi": "operational",
            "psutil": "operational",
            "monitoring": "ready"
        }
    }

@app.get("/api/v1/status")
async def system_status():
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
            "memory": memory.percent,
            "disk": 0
        },
        "last_scan": datetime.now().isoformat()
    }

@app.post("/api/v1/detect/scan-process")
async def scan_process(pid: int):
    try:
        process = psutil.Process(pid)
        return {
            "threat_level": "LOW",
            "confidence": 0.1,
            "suspicion_score": 10.0,
            "process_info": {
                "pid": pid,
                "name": process.name(),
                "status": "scanned",
                "cpu_percent": process.cpu_percent(),
                "memory_percent": process.memory_percent()
            }
        }
    except Exception as e:
        return {"error": str(e)}

@app.post("/api/v1/prevent/kill-process")
async def kill_process(pid: int):
    try:
        import signal
        import os
        os.kill(pid, signal.SIGTERM)
        return {
            "success": True,
            "message": f"Process {pid} terminated",
            "action": "process_killed"
        }
    except Exception as e:
        return {"error": str(e), "success": False}

@app.get("/api/v1/zero-trust/whitelist")
async def get_whitelist():
    return {
        "whitelist": [
            "firefox", "chrome", "code", "bash", "python", 
            "java", "node", "systemd", "kde", "gnome"
        ]
    }

if __name__ == "__main__":
    logger.info("🚀 Starting AI Ransomware Agent on http://localhost:8080")
    logger.info("📋 Available endpoints:")
    logger.info("   GET  /")
    logger.info("   GET  /health") 
    logger.info("   GET  /api/v1/status")
    logger.info("   POST /api/v1/detect/scan-process?pid=<pid>")
    logger.info("   POST /api/v1/prevent/kill-process?pid=<pid>")
    logger.info("   GET  /api/v1/zero-trust/whitelist")
    logger.info("   GET  /docs (API Documentation)")
    
    # Start without reload option
    uvicorn.run(app, host="0.0.0.0", port=8080)
