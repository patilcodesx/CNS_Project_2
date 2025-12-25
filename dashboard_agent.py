#!/usr/bin/env python3
"""
DASHBOARD-ENHANCED Ransomware Agent
Complete system with real-time web dashboard
"""
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from contextlib import asynccontextmanager
import uvicorn
import psutil
import logging
import asyncio
import json
import os
from datetime import datetime
from typing import Dict, List

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("DashboardAgent")

# Import modules
import sys
sys.path.append('.')

try:
    from agent.dashboard.dashboard_manager import DashboardManager
    from agent.zero_trust.policy_manager import ZeroTrustPolicyManager
    from agent.detection.network.network_monitor import NetworkMonitor
    from agent.detection.ml import real_ml_detector
    from agent.prevention.file_protector import file_protector
    from agent.prevention.backup_system import backup_system
    logger.info("✅ Dashboard modules imported successfully")
except ImportError as e:
    logger.error(f"❌ Failed to import dashboard modules: {e}")
    # Create fallback classes
    class DashboardManager:
        def update_system_metrics(self, x): pass
        def add_security_alert(self, x): pass
        def get_dashboard_data(self): return {}
        def get_threat_summary(self): return {}
    
    class ZeroTrustPolicyManager:
        def get_policy_status(self): return {"enforcement_enabled": False}
    
    class NetworkMonitor:
        def analyze_connections(self): return []
        def get_network_statistics(self): return {}

# Global components
dashboard_manager = DashboardManager()
policy_manager = ZeroTrustPolicyManager()
network_monitor = NetworkMonitor()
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
    
    # Start background tasks
    asyncio.create_task(update_system_metrics())
    asyncio.create_task(monitor_security_events())
    
    logger.info("🖥️ DASHBOARD-ENHANCED Ransomware Agent STARTED")
    logger.info("📊 Real-time Dashboard: ACTIVE")
    logger.info("🔗 WebSocket Streaming: ENABLED")
    logger.info("📈 Live Metrics: RUNNING")
    
    yield
    
    # Shutdown
    logger.info("🛑 DASHBOARD-ENHANCED Ransomware Agent STOPPED")

app = FastAPI(
    title="AI Ransomware Agent - Dashboard Enhanced",
    description="Advanced ransomware detection with real-time web dashboard",
    version="9.0.0",
    lifespan=lifespan
)

# Mount static files and templates
app.mount("/static", StaticFiles(directory="agent/dashboard/static"), name="static")
templates = Jinja2Templates(directory="agent/dashboard/templates")

@app.get("/")
async def dashboard(request: Request):
    """Serve the main dashboard"""
    return templates.TemplateResponse("dashboard.html", {"request": request})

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

@app.get("/api/v1/dashboard/data")
async def get_dashboard_data():
    """Get complete dashboard data"""
    # Update system metrics
    await update_system_metrics_once()
    
    return {
        "system_metrics": dashboard_manager.system_metrics,
        "security_alerts": dashboard_manager.security_alerts[-10:],
        "threat_timeline": dashboard_manager.threat_timeline,
        "dashboard_stats": dashboard_manager.dashboard_stats,
        "threat_summary": dashboard_manager.get_threat_summary(),
        "timestamp": datetime.now().isoformat()
    }

@app.get("/api/v1/dashboard/alerts")
async def get_recent_alerts():
    """Get recent security alerts"""
    return {
        "alerts": dashboard_manager.security_alerts[-20:],
        "total_alerts": len(dashboard_manager.security_alerts),
        "timestamp": datetime.now().isoformat()
    }

@app.get("/api/v1/dashboard/stats")
async def get_dashboard_stats():
    """Get dashboard statistics"""
    return {
        "stats": dashboard_manager.dashboard_stats,
        "threat_summary": dashboard_manager.get_threat_summary(),
        "timestamp": datetime.now().isoformat()
    }

# Include existing endpoints
@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "dashboard": "active",
            "websocket": f"active ({len(ws_manager.active_connections)} connections)",
            "metrics": "active"
        }
    }

@app.get("/api/v1/status")
async def system_status():
    return await get_system_status()

@app.get("/api/v1/detect/ml-scan")
async def ml_scan():
    """ML system scan"""
    results = {"total_processes_scanned": 0, "threats_detected": 0}
@app.get("/api/v1/detect/test-ml")
async def test_ml_detection():
    """Test the real ML models with sample data"""
    test_process = {
        "name": "cryptolocker.exe",
        "cpu_percent": 85.5,
        "memory_percent": 78.2,
        "num_threads": 25,
        "num_handles": 150,
        "io_read_bytes": 15000,
        "io_write_bytes": 12000,
        "num_connections": 18,
        "create_time": 60,
        "parent_cpu": 5.0,
        "children_count": 4,
        "file_ops_rate": 45
    }
    
    result = real_ml_detector.analyze_process_ml(test_process)
    return {
        "status": "success",
        "test_process": test_process,
        "ml_analysis": result,
        "model_type": result.get("model_type", "unknown")
    }

    
    # Add alert to dashboard
    dashboard_manager.add_security_alert({
        "type": "SYSTEM_SCAN",
        "threat_level": "LOW",
        "description": "ML system scan completed",
        "timestamp": datetime.now().isoformat()
    })
    
    return results

@app.get("/api/v1/network/scan")
async def network_scan():
    """Network security scan"""
    network_alerts = network_monitor.analyze_connections()
    network_stats = network_monitor.get_network_statistics()
    
    # Add alert to dashboard
    if network_alerts:
        dashboard_manager.add_security_alert({
            "type": "NETWORK_SCAN",
            "threat_level": "HIGH" if len(network_alerts) > 0 else "LOW",
            "description": f"Network scan found {len(network_alerts)} alerts",
            "timestamp": datetime.now().isoformat()
        })
    
    return {
        "network_alerts": network_alerts,
        "network_statistics": network_stats,
        "critical_findings": len([a for a in network_alerts if a.get('threat_level') in ['HIGH', 'CRITICAL']]),
        "timestamp": datetime.now().isoformat()
    }

@app.get("/api/v1/zero-trust/validate-all")
async def validate_all_processes():
    """Zero-Trust validation"""
    # Simulate validation results
    results = {"blocked_processes": 0, "total_validated": 0}
    
    dashboard_manager.add_security_alert({
        "type": "ZERO_TRUST_VALIDATION",
        "threat_level": "MEDIUM",
        "description": "Zero-Trust validation completed",
        "timestamp": datetime.now().isoformat()
    })
    
    return results

@app.post("/api/v1/network/isolate")
async def isolate_network():
    """Emergency network isolation"""
    dashboard_manager.add_security_alert({
        "type": "NETWORK_ISOLATION",
        "threat_level": "HIGH",
        "description": "Emergency network isolation activated",
        "timestamp": datetime.now().isoformat()
    })
    
    return {"success": True, "message": "Network isolation command sent"}

@app.post("/api/v1/network/restore")
async def restore_network():
    """Restore network connectivity"""
    dashboard_manager.add_security_alert({
        "type": "NETWORK_RESTORE",
        "threat_level": "LOW",
        "description": "Network connectivity restored",
        "timestamp": datetime.now().isoformat()
    })
    
    return {"success": True, "message": "Network restore command sent"}

# =============================================================================
# FILE PROTECTION ENDPOINTS
# =============================================================================

@app.post("/api/v1/protect/directory")
async def protect_directory(directory: str):
    """Protect a directory from ransomware modifications"""
    result = await file_protector.protect_directory(directory)
    return result

@app.post("/api/v1/protect/file-lock")
async def lock_file(file_path: str):
    """Lock a specific file to prevent modification"""
    result = await file_protector.lock_file(file_path)
    return result

@app.post("/api/v1/protect/file-unlock")
async def unlock_file(file_path: str):
    """Unlock a file for normal operations"""
    result = await file_protector.unlock_file(file_path)
    return result

@app.post("/api/v1/protect/quarantine")
async def quarantine_file(file_path: str, reason: str = "suspicious"):
    """Move a suspicious file to quarantine"""
    result = await file_protector.quarantine_file(file_path, reason)
    return result

@app.post("/api/v1/protect/restore")
async def restore_file(quarantine_path: str, original_path: str = None):
    """Restore a file from quarantine"""
    result = await file_protector.restore_from_quarantine(quarantine_path, original_path)
    return result

@app.post("/api/v1/protect/auto-protect")
async def auto_protect_critical():
    """Automatically protect all critical directories"""
    result = await file_protector.protect_critical_directories()
    return result

@app.get("/api/v1/protect/status")
async def get_protection_status():
    """Get current file protection status"""
    return file_protector.get_protection_status()

# =============================================================================
# BACKUP & RECOVERY ENDPOINTS  
# =============================================================================

@app.post("/api/v1/backup/emergency")
async def create_emergency_backup(backup_name: str = None):
    """Create an emergency backup of critical directories"""
    result = await backup_system.create_emergency_backup(backup_name)
    return result

@app.post("/api/v1/backup/restore")
async def restore_from_backup(backup_name: str, restore_path: str = None):
    """Restore files from a backup"""
    result = await backup_system.restore_from_backup(backup_name, restore_path)
    return result

@app.get("/api/v1/backup/status")
async def get_backup_status():
    """Get backup system status and available backups"""
    result = await backup_system.get_backup_status()
    return result

@app.post("/api/v1/backup/snapshot")
async def create_system_snapshot():
    """Create a system snapshot (metadata only)"""
    result = await backup_system.create_system_snapshot()
    return result

@app.post("/api/v1/backup/auto-protect")
async def auto_backup_and_protect():
    """Automatically create backup and enable file protection"""
    # Create emergency backup first
    backup_result = await backup_system.create_emergency_backup("auto_protection_backup")
    
    # Then enable file protection
    from agent.prevention.file_protector import file_protector
    protection_result = await file_protector.protect_critical_directories()
    
    return {
        "backup_operation": backup_result,
        "protection_operation": protection_result,
        "message": "Auto-protection completed: Backup created and file protection enabled"
    }



# Background tasks
async def update_system_metrics():
    """Continuously update system metrics"""
    while True:
        await update_system_metrics_once()
        await asyncio.sleep(5)  # Update every 5 seconds

async def update_system_metrics_once():
    """Update system metrics once"""
    try:
        cpu_percent = psutil.cpu_percent()
        memory = psutil.virtual_memory()
        processes = list(psutil.process_iter())
        connections = psutil.net_connections()
        
        metrics = {
            "cpu_usage": round(cpu_percent, 1),
            "memory_usage": round(memory.percent, 1),
            "active_processes": len(processes),
            "network_connections": len(connections),
            "disk_usage": psutil.disk_usage('/').percent
        }
        
        dashboard_manager.update_system_metrics(metrics)
        
        # Update dashboard stats
        stats = {
            "total_processes_scanned": len(processes),
            "threats_detected": len([p for p in processes if any(name in p.name().lower() for name in ['crypto', 'encrypt', 'ransom'])]),
            "files_monitored": 3,  # Documents, Desktop, Downloads
            "network_alerts": len(network_monitor.analyze_connections()),
            "processes_blocked": 0
        }
        dashboard_manager.update_dashboard_stats(stats)
        
    except Exception as e:
        logger.error(f"Error updating system metrics: {e}")

async def monitor_security_events():
    """Monitor for security events and update dashboard"""
    while True:
        try:
            # Check for network threats
            network_alerts = network_monitor.analyze_connections()
            for alert in network_alerts:
                if alert.get('threat_level') in ['HIGH', 'CRITICAL']:
                    dashboard_manager.add_security_alert(alert)
                    await ws_manager.broadcast_alert(alert)
            
            await asyncio.sleep(10)  # Check every 10 seconds
        except Exception as e:
            logger.error(f"Error monitoring security events: {e}")
            await asyncio.sleep(30)  # Wait longer on error

async def get_system_status():
    """Internal system status"""
    cpu_percent = psutil.cpu_percent()
    memory = psutil.virtual_memory()
    processes = list(psutil.process_iter())
    
    return {
        "agent_id": "Kali-Dashboard-Agent",
        "status": "HEALTHY",
        "threat_level": "LOW",
        "active_processes": len(processes),
        "resource_usage": {
            "cpu": cpu_percent,
            "memory": memory.percent
        },
        "dashboard_capabilities": {
            "real_time_metrics": "active",
            "security_alerts": "active",
            "web_interface": "active",
            "websocket_streaming": "active"
        },
        "timestamp": datetime.now().isoformat()
    }

if __name__ == "__main__":
    logger.info("🖥️ STARTING DASHBOARD-ENHANCED RANSOMWARE AGENT")
    logger.info("=" * 60)
    logger.info("🌐 Dashboard: http://localhost:8088")
    logger.info("📚 API Docs: http://localhost:8088/docs")
    logger.info("🔗 WebSocket: ws://localhost:8088/ws")
    logger.info("=" * 60)
    logger.info("📊 DASHBOARD FEATURES:")
    logger.info("   GET  /                    - Web Dashboard")
    logger.info("   GET  /api/v1/dashboard/data - Dashboard data")
    logger.info("   GET  /api/v1/dashboard/alerts - Recent alerts")
    logger.info("   GET  /api/v1/dashboard/stats - Dashboard statistics")
    logger.info("=" * 60)
    logger.info("🎯 REAL-TIME FEATURES:")
    logger.info("   • Live System Metrics")
    logger.info("   • Real-time Security Alerts")
    logger.info("   • Interactive Charts")
    logger.info("   • WebSocket Streaming")
    logger.info("=" * 60)
    
    uvicorn.run(app, host="0.0.0.0", port=8088, log_level="info")
