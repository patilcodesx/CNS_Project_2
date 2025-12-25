#!/usr/bin/env python3
"""
ENHANCED AI RANSOMWARE AGENT WITH NETWORK MONITORING
Complete detection system with process, file, and network analysis
"""
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from contextlib import asynccontextmanager
import uvicorn
import psutil
import logging
import asyncio
import json
import os
from datetime import datetime
from typing import Dict

# Import enhanced detection modules
import sys
sys.path.append('.')

from agent.detection.ensemble_detector import EnsembleDetector
from agent.prevention.network_isolation import NetworkIsolation

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('enhanced_agent.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("EnhancedRansomwareAgent")

# Global components
ensemble_detector = EnsembleDetector()
network_isolation = NetworkIsolation()
ws_manager = None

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
                logger.error(f"WebSocket error: {e}")

def file_alert_callback(alert_data):
    """Callback for file system alerts"""
    logger.warning(f"🚨 FILE ALERT: {alert_data}")
    asyncio.create_task(ws_manager.broadcast_alert(alert_data))

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    global ws_manager
    ws_manager = WebSocketManager()
    
    # Initialize file monitoring
    watch_paths = [
        os.path.expanduser("~/Documents"),
        os.path.expanduser("~/Desktop"), 
        os.path.expanduser("~/Downloads"),
        os.path.expanduser("~/Pictures")
    ]
    
    ensemble_detector.initialize_file_monitoring(file_alert_callback, watch_paths)
    
    logger.info("🎯 Enhanced Ransomware Agent with Network Monitoring STARTED")
    logger.info("📡 Network monitoring: ACTIVE")
    logger.info("🔍 Process detection: ACTIVE") 
    logger.info("📁 File monitoring: ACTIVE")
    logger.info("🛡️ Prevention system: ACTIVE")
    
    yield
    
    # Shutdown
    logger.info("🛑 Enhanced Ransomware Agent STOPPED")

app = FastAPI(
    title="AI Ransomware Agent - Network Enhanced",
    description="Complete ransomware detection with network monitoring",
    version="5.0.0",
    lifespan=lifespan
)

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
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
        "message": "🛡️ ENHANCED AI Ransomware Agent - NETWORK MONITORING ACTIVE",
        "status": "operational",
        "version": "5.0.0",
        "port": 8082,
        "features": [
            "Real-time File System Monitoring",
            "Advanced Process Behavior Analysis", 
            "Network Traffic Analysis",
            "SMB/Lateral Movement Detection",
            "Data Exfiltration Detection",
            "WebSocket Real-time Alerts",
            "Automated Network Isolation"
        ]
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "file_monitor": "active",
            "process_detector": "active",
            "network_monitor": "active",
            "network_isolation": "active",
            "websocket": f"active ({len(ws_manager.active_connections)} connections)"
        }
    }

@app.get("/api/v1/status")
async def system_status():
    return await get_system_status()

@app.get("/api/v1/detect/scan-all")
async def comprehensive_scan():
    """Complete system scan with all detection methods"""
    results = ensemble_detector.analyze_system()
    
    # Send alerts for critical findings
    if results["overall_threat_level"] in ["HIGH", "CRITICAL"]:
        await ws_manager.broadcast_alert({
            "type": "SYSTEM_THREAT_ALERT",
            "threat_level": results["overall_threat_level"],
            "findings": {
                "critical_processes": results["threat_summary"]["critical"],
                "high_processes": results["threat_summary"]["high"],
                "network_alerts": len(results["network_analysis"])
            },
            "recommended_actions": results["recommended_actions"]
        })
    
    return results

@app.get("/api/v1/detect/network-scan")
async def network_scan():
    """Network-focused scan"""
    results = ensemble_detector.analyze_network_only()
    
    # Alert on network threats
    if results["network_analysis"]:
        await ws_manager.broadcast_alert({
            "type": "NETWORK_THREAT_ALERT",
            "alerts_found": len(results["network_analysis"]),
            "network_stats": results["network_statistics"]
        })
    
    return results

@app.post("/api/v1/prevent/isolate-network")
async def isolate_network():
    """Emergency network isolation"""
    result = network_isolation.isolate_network()
    
    await ws_manager.broadcast_alert({
        "type": "NETWORK_ISOLATION_ACTIVATED",
        "action": "network_isolation",
        "success": result["success"],
        "timestamp": datetime.now().isoformat()
    })
    
    return result

@app.post("/api/v1/prevent/block-ip")
async def block_ip(ip: str):
    """Block specific IP address"""
    result = network_isolation.block_ip(ip)
    
    if result["success"]:
        await ws_manager.broadcast_alert({
            "type": "IP_BLOCKED",
            "ip_address": ip,
            "timestamp": datetime.now().isoformat()
        })
    
    return result

@app.post("/api/v1/prevent/restore-network")
async def restore_network():
    """Restore network connectivity"""
    result = network_isolation.restore_network()
    
    await ws_manager.broadcast_alert({
        "type": "NETWORK_RESTORED",
        "action": "network_restore",
        "success": result["success"],
        "timestamp": datetime.now().isoformat()
    })
    
    return result

@app.get("/api/v1/network/status")
async def network_status():
    """Get network isolation status"""
    return network_isolation.get_isolation_status()

async def get_system_status():
    """Internal system status"""
    cpu_percent = psutil.cpu_percent()
    memory = psutil.virtual_memory()
    processes = list(psutil.process_iter())
    
    return {
        "agent_id": "Kali-Network-Enhanced-Agent",
        "status": "HEALTHY",
        "threat_level": "LOW",
        "active_processes": len(processes),
        "resource_usage": {
            "cpu": cpu_percent,
            "memory": memory.percent
        },
        "monitoring": {
            "file_monitor": "active",
            "process_detector": "active",
            "network_monitor": "active",
            "network_isolation": "ready"
        },
        "timestamp": datetime.now().isoformat()
    }

if __name__ == "__main__":
    logger.info("🚀 STARTING NETWORK-ENHANCED AI RANSOMWARE AGENT")
    logger.info("=" * 60)
    logger.info("🌐 Server: http://localhost:8082")
    logger.info("📚 Docs: http://localhost:8082/docs")
    logger.info("🔗 WebSocket: ws://localhost:8082/ws")
    logger.info("=" * 60)
    logger.info("📋 NEW NETWORK FEATURES:")
    logger.info("   GET  /api/v1/detect/network-scan    - Network analysis")
    logger.info("   POST /api/v1/prevent/isolate-network - Emergency isolation")
    logger.info("   POST /api/v1/prevent/block-ip       - Block IP address")
    logger.info("   POST /api/v1/prevent/restore-network - Restore network")
    logger.info("   GET  /api/v1/network/status         - Isolation status")
    logger.info("=" * 60)
    
    uvicorn.run(app, host="0.0.0.0", port=8082, log_level="info")
