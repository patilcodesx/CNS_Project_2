#!/usr/bin/env python3
"""
NETWORK-ENHANCED Ransomware Agent - FIXED VERSION
Complete system with network monitoring and isolation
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
from typing import Dict, List  # FIXED: Added missing imports

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("NetworkEnhancedAgent")

# Import network modules
import sys
sys.path.append('.')

try:
    from agent.detection.network.network_monitor import NetworkMonitor
    from agent.prevention.network_isolation import NetworkIsolation
    logger.info("✅ Network modules imported successfully")
except ImportError as e:
    logger.error(f"❌ Failed to import network modules: {e}")
    # Create fallback classes
    class NetworkMonitor:
        def analyze_connections(self): return []
        def get_network_statistics(self): return {"error": "Network monitor not available"}
        def get_monitor_status(self): return {"status": "inactive"}
    
    class NetworkIsolation:
        def isolate_network(self): return {"success": False, "error": "Not available"}
        def block_smb_traffic(self): return {"success": False, "error": "Not available"}
        def get_isolation_status(self): return {"isolation_active": False}

# Global components
network_monitor = NetworkMonitor()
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

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    global ws_manager
    ws_manager = WebSocketManager()
    
    logger.info("🌐 NETWORK-ENHANCED Ransomware Agent STARTED")
    logger.info("📡 Network Monitoring: ACTIVE")
    logger.info("🛡️ Network Isolation: READY")
    logger.info("🚨 Real-time Alerts: ENABLED")
    
    yield
    
    # Shutdown
    logger.info("🛑 NETWORK-ENHANCED Ransomware Agent STOPPED")

app = FastAPI(
    title="AI Ransomware Agent - Network Enhanced",
    description="Advanced ransomware detection with network monitoring",
    version="7.0.0",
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
        "message": "🌐 NETWORK-ENHANCED Ransomware Agent - ACTIVE",
        "status": "operational",
        "version": "7.0.0",
        "port": 8085,
        "network_features": [
            "SMB Traffic Monitoring",
            "Lateral Movement Detection",
            "Port Scanning Detection",
            "Data Exfiltration Detection",
            "Network Isolation",
            "Real-time Network Alerts"
        ]
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "network_monitor": "active",
            "network_isolation": "ready",
            "websocket": f"active ({len(ws_manager.active_connections)} connections)"
        },
        "network_status": network_monitor.get_monitor_status()
    }

@app.get("/api/v1/status")
async def system_status():
    return await get_system_status()

@app.get("/api/v1/network/scan")
async def network_scan():
    """Perform comprehensive network analysis"""
    logger.info("🌐 Starting network security scan...")
    
    network_alerts = network_monitor.analyze_connections()
    network_stats = network_monitor.get_network_statistics()
    
    # Send alerts for critical network findings
    critical_alerts = [alert for alert in network_alerts if alert.get('threat_level') in ['HIGH', 'CRITICAL']]
    
    if critical_alerts:
        await ws_manager.broadcast_alert({
            "type": "NETWORK_THREAT_DETECTED",
            "critical_alerts": len(critical_alerts),
            "threat_level": "HIGH",
            "description": f"Found {len(critical_alerts)} critical network threats"
        })
    
    return {
        "scan_timestamp": datetime.now().isoformat(),
        "network_alerts": network_alerts,
        "network_statistics": network_stats,
        "critical_findings": len(critical_alerts),
        "recommended_actions": _get_network_recommendations(network_alerts)  # FIXED: removed self
    }

@app.get("/api/v1/network/status")
async def network_status():
    """Get network monitoring status"""
    return {
        "monitor_status": network_monitor.get_monitor_status(),
        "isolation_status": network_isolation.get_isolation_status(),
        "network_statistics": network_monitor.get_network_statistics(),
        "timestamp": datetime.now().isoformat()
    }

@app.post("/api/v1/network/isolate")
async def isolate_network():
    """Emergency network isolation"""
    result = network_isolation.isolate_network()
    
    if result["success"]:
        await ws_manager.broadcast_alert({
            "type": "NETWORK_ISOLATION_ACTIVATED",
            "action": "full_network_isolation",
            "timestamp": datetime.now().isoformat(),
            "message": "SYSTEM ISOLATED FROM NETWORK - EMERGENCY CONTAINMENT"
        })
    
    return result

@app.post("/api/v1/network/block-smb")
async def block_smb():
    """Block SMB traffic (common ransomware propagation)"""
    result = network_isolation.block_smb_traffic()
    
    if result["success"]:
        await ws_manager.broadcast_alert({
            "type": "SMB_BLOCKED",
            "action": "smb_traffic_blocked",
            "timestamp": datetime.now().isoformat(),
            "message": "SMB traffic blocked - Preventing lateral movement"
        })
    
    return result

@app.post("/api/v1/network/block-ip")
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

@app.post("/api/v1/network/restore")
async def restore_network():
    """Restore network connectivity"""
    result = network_isolation.restore_network()
    
    if result["success"]:
        await ws_manager.broadcast_alert({
            "type": "NETWORK_RESTORED",
            "action": "network_restored",
            "timestamp": datetime.now().isoformat(),
            "message": "Network connectivity restored"
        })
    
    return result

def _get_network_recommendations(network_alerts: List[Dict]) -> List[str]:
    """Generate recommendations based on network findings"""
    recommendations = []
    
    # Check for SMB-related threats
    smb_alerts = [alert for alert in network_alerts if 'SMB' in str(alert)]
    if smb_alerts:
        recommendations.append("BLOCK_SMB_TRAFFIC - Potential lateral movement detected")
    
    # Check for port scanning
    port_scan_alerts = [alert for alert in network_alerts if alert.get('type') == 'PORT_SCANNING_DETECTED']
    if port_scan_alerts:
        recommendations.append("INCREASE_NETWORK_MONITORING - Port scanning detected")
    
    # Check for data exfiltration
    data_alerts = [alert for alert in network_alerts if alert.get('type') == 'HIGH_DATA_TRANSFER']
    if data_alerts:
        recommendations.append("INVESTIGATE_DATA_TRANSFER - High data transfer detected")
    
    return recommendations if recommendations else ["NETWORK_STATUS_NORMAL - No immediate action needed"]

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
        "network_capabilities": {
            "monitoring": "active",
            "isolation": "ready",
            "smb_detection": "active",
            "lateral_movement_detection": "active"
        },
        "timestamp": datetime.now().isoformat()
    }

if __name__ == "__main__":
    logger.info("🌐 STARTING NETWORK-ENHANCED RANSOMWARE AGENT")
    logger.info("=" * 60)
    logger.info("🌐 Server: http://localhost:8085")
    logger.info("📚 Docs: http://localhost:8085/docs")
    logger.info("🔗 WebSocket: ws://localhost:8085/ws")
    logger.info("=" * 60)
    logger.info("🛡️ NEW NETWORK SECURITY FEATURES:")
    logger.info("   GET  /api/v1/network/scan     - Network security scan")
    logger.info("   GET  /api/v1/network/status   - Network monitoring status")
    logger.info("   POST /api/v1/network/isolate  - Emergency network isolation")
    logger.info("   POST /api/v1/network/block-smb - Block SMB traffic")
    logger.info("   POST /api/v1/network/block-ip - Block specific IP")
    logger.info("   POST /api/v1/network/restore  - Restore network")
    logger.info("=" * 60)
    logger.info("📡 MONITORING CAPABILITIES:")
    logger.info("   • SMB Traffic Detection")
    logger.info("   • Lateral Movement Detection") 
    logger.info("   • Port Scanning Detection")
    logger.info("   • Data Exfiltration Detection")
    logger.info("=" * 60)
    
    uvicorn.run(app, host="0.0.0.0", port=8085, log_level="info")
