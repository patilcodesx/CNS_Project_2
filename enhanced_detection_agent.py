#!/usr/bin/env python3
"""
Enhanced AI Ransomware Agent with Complete Detection Engine
"""
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, BackgroundTasks
import uvicorn
import psutil
import logging
import asyncio
import json
import os
from datetime import datetime
from typing import Dict, List
import threading
import time

# Import our new detection modules
import sys
sys.path.append('agent/detection')

from process_detector import ProcessDetector
from ensemble_detector import EnsembleDetector
from file_monitor import FileMonitor

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("EnhancedRansomwareAgent")

app = FastAPI(title="AI Ransomware Agent - Enhanced Detection", version="3.0.0")

# Global components
process_detector = ProcessDetector()
ensemble_detector = EnsembleDetector()
file_monitor = None

class WebSocketManager:
    def __init__(self):
        self.active_connections = []
    
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info("🔗 WebSocket client connected")
    
    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
        logger.info("🔌 WebSocket client disconnected")
    
    async def broadcast_alert(self, alert_data: Dict):
        message = {
            "type": "SECURITY_ALERT",
            "timestamp": datetime.now().isoformat(),
            "data": alert_data
        }
        for connection in self.active_connections:
            try:
                await connection.send_text(json.dumps(message))
            except Exception as e:
                logger.error(f"Error sending WebSocket message: {e}")

ws_manager = WebSocketManager()

def file_alert_callback(alert_data):
    """Callback for file system alerts"""
    logger.warning(f"🚨 File System Alert: {alert_data}")
    # Broadcast via WebSocket
    asyncio.create_task(ws_manager.broadcast_alert(alert_data))

@app.on_event("startup")
async def startup_event():
    """Initialize monitoring on startup"""
    global file_monitor
    
    # Initialize file monitoring
    watch_paths = [
        os.path.expanduser("~/Documents"),
        os.path.expanduser("~/Desktop"),
        os.path.expanduser("~/Downloads")
    ]
    
    file_monitor = ensemble_detector.initialize_file_monitoring(file_alert_callback, watch_paths)
    file_monitor.start()
    
    logger.info("🛡️ Enhanced Ransomware Agent Started")

@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown"""
    if file_monitor:
        file_monitor.stop()
    logger.info("🛑 Enhanced Ransomware Agent Stopped")

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            # Handle incoming messages
            message = json.loads(data)
            if message.get("type") == "REQUEST_STATUS":
                status = await get_system_status()
                await websocket.send_text(json.dumps({
                    "type": "STATUS_UPDATE",
                    "status": status
                }))
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)

@app.get("/")
async def root():
    return {
        "message": "🛡️ Enhanced AI Ransomware Agent - Detection Engine Active",
        "status": "operational",
        "version": "3.0.0",
        "features": [
            "Process Behavior Analysis",
            "File System Monitoring", 
            "Real-time Threat Detection",
            "WebSocket Alerts"
        ]
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "fastapi": "operational",
            "process_detector": "active",
            "file_monitor": "active" if file_monitor else "inactive",
            "websocket": "active"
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
            "memory": memory.percent
        },
        "monitoring": {
            "file_monitor": "active",
            "process_detector": "active"
        },
        "last_scan": datetime.now().isoformat()
    }

@app.post("/api/v1/detect/scan-process")
async def scan_process(pid: int):
    """Enhanced process scanning with behavioral analysis"""
    result = process_detector.analyze_process(pid)
    
    # Send alert if high threat
    if result.get('threat_level') in ['HIGH', 'CRITICAL']:
        await ws_manager.broadcast_alert({
            "type": "SUSPICIOUS_PROCESS",
            "process_info": result.get('process_info', {}),
            "threat_level": result.get('threat_level'),
            "threat_score": result.get('threat_score')
        })
    
    return result

@app.get("/api/v1/detect/scan-all")
async def scan_all_processes():
    """Scan all processes for threats"""
    results = process_detector.scan_all_processes()
    
    # Send alerts for high threat processes
    for result in results:
        if result.get('threat_level') in ['HIGH', 'CRITICAL']:
            await ws_manager.broadcast_alert({
                "type": "SUSPICIOUS_PROCESS",
                "process_info": result.get('process_info', {}),
                "threat_level": result.get('threat_level'),
                "threat_score": result.get('threat_score')
            })
    
    return {
        "scan_timestamp": datetime.now().isoformat(),
        "total_processes_scanned": len(results),
        "suspicious_processes": results,
        "critical_count": len([r for r in results if r.get('threat_level') == 'CRITICAL']),
        "high_count": len([r for r in results if r.get('threat_level') == 'HIGH'])
    }

@app.get("/api/v1/detect/system-scan")
async def full_system_scan():
    """Complete system analysis using ensemble detector"""
    results = ensemble_detector.analyze_system()
    return results

@app.post("/api/v1/prevent/kill-process")
async def kill_process(pid: int):
    """Kill a suspicious process"""
    try:
        import signal
        import os
        os.kill(pid, signal.SIGTERM)
        
        # Log the action
        logger.warning(f"🛑 Process {pid} terminated")
        
        return {
            "success": True,
            "message": f"Process {pid} terminated",
            "action": "process_killed",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        return {"error": str(e), "success": False}

async def get_system_status():
    """Get comprehensive system status"""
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

if __name__ == "__main__":
    logger.info("🚀 Starting Enhanced AI Ransomware Agent on http://localhost:8080")
    logger.info("📋 Enhanced Endpoints:")
    logger.info("   GET  /api/v1/detect/scan-all")
    logger.info("   GET  /api/v1/detect/system-scan") 
    logger.info("   POST /api/v1/detect/scan-process?pid=<pid>")
    logger.info("   WS   /ws (Real-time alerts)")
    
    uvicorn.run(app, host="0.0.0.0", port=8080)
