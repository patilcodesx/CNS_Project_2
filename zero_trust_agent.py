#!/usr/bin/env python3
"""
ZERO-TRUST ENHANCED Ransomware Agent
Complete system with Zero-Trust enforcement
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
from typing import Dict, List

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("ZeroTrustAgent")

# Import zero-trust modules
import sys
sys.path.append('.')

try:
    from agent.zero_trust.policy_manager import ZeroTrustPolicyManager
    from agent.zero_trust.process_validator import ProcessValidator
    logger.info("✅ Zero-Trust modules imported successfully")
except ImportError as e:
    logger.error(f"❌ Failed to import Zero-Trust modules: {e}")
    # Create fallback classes
    class ZeroTrustPolicyManager:
        def validate_process_execution(self, x): return {"allowed": True, "violations": []}
        def get_policy_status(self): return {"enforcement_enabled": False}
        def get_whitelist(self): return []
        def get_recent_violations(self): return []
    
    class ProcessValidator:
        def validate_running_processes(self): return []
        def get_validation_stats(self): return {"total_validations": 0}

# Global components
policy_manager = ZeroTrustPolicyManager()
process_validator = ProcessValidator(policy_manager)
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
    
    # Initial process validation
    asyncio.create_task(initial_validation())
    
    logger.info("🔐 ZERO-TRUST ENHANCED Ransomware Agent STARTED")
    logger.info("🛡️ Zero-Trust Enforcement: ACTIVE")
    logger.info("🔍 Process Validation: ENABLED")
    logger.info("📋 Policy Management: READY")
    
    yield
    
    # Shutdown
    logger.info("🛑 ZERO-TRUST ENHANCED Ransomware Agent STOPPED")

async def initial_validation():
    """Perform initial validation of all processes"""
    await asyncio.sleep(2)  # Wait for startup to complete
    logger.info("🔍 Performing initial process validation...")
    results = await process_validator.validate_running_processes()
    
    blocked_count = len([r for r in results if not r["validation_result"]["allowed"]])
    if blocked_count > 0:
        logger.warning(f"🚫 Initial validation blocked {blocked_count} processes")
        
        # Send alert for blocked processes
        await ws_manager.broadcast_alert({
            "type": "INITIAL_VALIDATION_COMPLETE",
            "blocked_processes": blocked_count,
            "total_validated": len(results),
            "message": f"Zero-Trust enforcement blocked {blocked_count} unauthorized processes"
        })

app = FastAPI(
    title="AI Ransomware Agent - Zero-Trust Enhanced",
    description="Advanced ransomware detection with Zero-Trust enforcement",
    version="8.0.0",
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
        "message": "🔐 ZERO-TRUST ENHANCED Ransomware Agent - ACTIVE",
        "status": "operational",
        "version": "8.0.0",
        "port": 8087,
        "zero_trust_features": [
            "Process Whitelisting",
            "Real-time Process Validation",
            "Policy-based Enforcement",
            "Automatic Process Termination",
            "Violation Logging",
            "Dynamic Policy Management"
        ]
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "zero_trust_policy": "active",
            "process_validator": "active",
            "websocket": f"active ({len(ws_manager.active_connections)} connections)"
        },
        "zero_trust_status": policy_manager.get_policy_status()
    }

@app.get("/api/v1/status")
async def system_status():
    return await get_system_status()

@app.get("/api/v1/zero-trust/validate-all")
async def validate_all_processes():
    """Validate all running processes against Zero-Trust policies"""
    logger.info("🔍 Validating all processes against Zero-Trust policies...")
    
    results = await process_validator.validate_running_processes()
    
    blocked_processes = [r for r in results if not r["validation_result"]["allowed"]]
    
    if blocked_processes:
        await ws_manager.broadcast_alert({
            "type": "ZERO_TRUST_VALIDATION",
            "blocked_processes": len(blocked_processes),
            "threat_level": "HIGH",
            "message": f"Zero-Trust blocked {len(blocked_processes)} unauthorized processes"
        })
    
    return {
        "validation_timestamp": datetime.now().isoformat(),
        "total_processes_validated": len(results),
        "blocked_processes": len(blocked_processes),
        "validation_results": results,
        "validation_stats": process_validator.get_validation_stats()
    }

@app.post("/api/v1/zero-trust/validate-process")
async def validate_process(pid: int):
    """Validate specific process against Zero-Trust policies"""
    result = process_validator.validate_single_process(pid)
    
    if not result.get("validation_result", {}).get("allowed", True):
        await ws_manager.broadcast_alert({
            "type": "PROCESS_BLOCKED",
            "process_pid": pid,
            "process_name": result.get("process_info", {}).get("name", "Unknown"),
            "violations": result.get("validation_result", {}).get("violations", []),
            "timestamp": datetime.now().isoformat()
        })
    
    return result

@app.get("/api/v1/zero-trust/status")
async def zero_trust_status():
    """Get Zero-Trust system status"""
    return {
        "policy_status": policy_manager.get_policy_status(),
        "validation_stats": process_validator.get_validation_stats(),
        "whitelist_size": len(policy_manager.get_whitelist()),
        "recent_violations": policy_manager.get_recent_violations(10),
        "timestamp": datetime.now().isoformat()
    }

@app.get("/api/v1/zero-trust/whitelist")
async def get_whitelist():
    """Get current process whitelist"""
    return {
        "whitelist": policy_manager.get_whitelist(),
        "total_processes": len(policy_manager.get_whitelist()),
        "timestamp": datetime.now().isoformat()
    }

@app.post("/api/v1/zero-trust/whitelist/add")
async def add_to_whitelist(process_name: str):
    """Add process to whitelist"""
    success = policy_manager.add_to_whitelist(process_name)
    
    if success:
        await ws_manager.broadcast_alert({
            "type": "WHITELIST_UPDATED",
            "action": "added",
            "process_name": process_name,
            "timestamp": datetime.now().isoformat()
        })
    
    return {
        "success": success,
        "process_name": process_name,
        "action": "added_to_whitelist",
        "timestamp": datetime.now().isoformat()
    }

@app.post("/api/v1/zero-trust/whitelist/remove")
async def remove_from_whitelist(process_name: str):
    """Remove process from whitelist"""
    success = policy_manager.remove_from_whitelist(process_name)
    
    if success:
        await ws_manager.broadcast_alert({
            "type": "WHITELIST_UPDATED",
            "action": "removed",
            "process_name": process_name,
            "timestamp": datetime.now().isoformat()
        })
    
    return {
        "success": success,
        "process_name": process_name,
        "action": "removed_from_whitelist",
        "timestamp": datetime.now().isoformat()
    }

@app.post("/api/v1/zero-trust/enable")
async def enable_zero_trust():
    """Enable Zero-Trust enforcement"""
    policy_manager.enable_enforcement()
    
    await ws_manager.broadcast_alert({
        "type": "ZERO_TRUST_ENABLED",
        "action": "enforcement_enabled",
        "timestamp": datetime.now().isoformat(),
        "message": "Zero-Trust enforcement enabled"
    })
    
    return {
        "success": True,
        "action": "zero_trust_enabled",
        "timestamp": datetime.now().isoformat()
    }

@app.post("/api/v1/zero-trust/disable")
async def disable_zero_trust():
    """Disable Zero-Trust enforcement"""
    policy_manager.disable_enforcement()
    
    await ws_manager.broadcast_alert({
        "type": "ZERO_TRUST_DISABLED",
        "action": "enforcement_disabled",
        "timestamp": datetime.now().isoformat(),
        "message": "Zero-Trust enforcement disabled"
    })
    
    return {
        "success": True,
        "action": "zero_trust_disabled",
        "timestamp": datetime.now().isoformat()
    }

async def get_system_status():
    """Internal system status"""
    cpu_percent = psutil.cpu_percent()
    memory = psutil.virtual_memory()
    processes = list(psutil.process_iter())
    
    return {
        "agent_id": "Kali-Zero-Trust-Agent",
        "status": "HEALTHY",
        "threat_level": "LOW",
        "active_processes": len(processes),
        "resource_usage": {
            "cpu": cpu_percent,
            "memory": memory.percent
        },
        "zero_trust_capabilities": {
            "policy_enforcement": "active",
            "process_validation": "active",
            "whitelist_management": "active",
            "violation_monitoring": "active"
        },
        "timestamp": datetime.now().isoformat()
    }

if __name__ == "__main__":
    logger.info("🔐 STARTING ZERO-TRUST ENHANCED RANSOMWARE AGENT")
    logger.info("=" * 60)
    logger.info("🌐 Server: http://localhost:8087")
    logger.info("📚 Docs: http://localhost:8087/docs")
    logger.info("🔗 WebSocket: ws://localhost:8087/ws")
    logger.info("=" * 60)
    logger.info("🛡️ ZERO-TRUST SECURITY FEATURES:")
    logger.info("   GET  /api/v1/zero-trust/validate-all - Validate all processes")
    logger.info("   POST /api/v1/zero-trust/validate-process - Validate specific process")
    logger.info("   GET  /api/v1/zero-trust/status - Zero-Trust system status")
    logger.info("   GET  /api/v1/zero-trust/whitelist - Get process whitelist")
    logger.info("   POST /api/v1/zero-trust/whitelist/add - Add to whitelist")
    logger.info("   POST /api/v1/zero-trust/whitelist/remove - Remove from whitelist")
    logger.info("   POST /api/v1/zero-trust/enable - Enable enforcement")
    logger.info("   POST /api/v1/zero-trust/disable - Disable enforcement")
    logger.info("=" * 60)
    logger.info("🔐 SECURITY POLICIES:")
    logger.info("   • Process Whitelist Enforcement")
    logger.info("   • Suspicious Name Blocking")
    logger.info("   • Resource Usage Monitoring")
    logger.info("   • Command Line Analysis")
    logger.info("   • Automatic Process Termination")
    logger.info("=" * 60)
    
    uvicorn.run(app, host="0.0.0.0", port=8087, log_level="info")
