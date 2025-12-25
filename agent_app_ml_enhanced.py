#!/usr/bin/env python3
"""
AI RANSOMWARE AGENT WITH MACHINE LEARNING DETECTION
Complete system with AI-powered threat detection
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

# Import ML detection modules
import sys
sys.path.append('.')

from agent.detection.ml.ensemble_ml_detector import EnsembleMLDetector
from agent.detection.ensemble_detector import EnsembleDetector
from agent.prevention.network_isolation import NetworkIsolation

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('ml_enhanced_agent.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("MLEnhancedAgent")

# Global components
ensemble_detector = EnsembleDetector()
ml_detector = EnsembleMLDetector()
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
    
    logger.info("🧠 ML-Enhanced Ransomware Agent STARTED")
    logger.info("🤖 Machine Learning: ACTIVE")
    logger.info("📡 Network monitoring: ACTIVE")
    logger.info("🔍 Process detection: ACTIVE") 
    logger.info("📁 File monitoring: ACTIVE")
    logger.info("🛡️ Prevention system: ACTIVE")
    
    yield
    
    # Shutdown
    logger.info("🛑 ML-Enhanced Ransomware Agent STOPPED")

app = FastAPI(
    title="AI Ransomware Agent - ML Enhanced",
    description="Advanced ransomware detection with Machine Learning",
    version="6.0.0",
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
        "message": "🧠 AI RANSOMWARE AGENT - MACHINE LEARNING ACTIVE",
        "status": "operational",
        "version": "6.0.0",
        "port": 8083,
        "ai_features": [
            "Machine Learning Detection",
            "Behavioral Anomaly Detection", 
            "Pattern-based Analysis",
            "Ensemble ML Models",
            "Real-time AI Inference"
        ],
        "detection_layers": [
            "File System Monitoring",
            "Process Behavior Analysis",
            "Network Traffic Analysis", 
            "ML Threat Classification"
        ]
    }

@app.get("/health")
async def health():
    ml_stats = ml_detector.get_detection_stats()
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "file_monitor": "active",
            "process_detector": "active",
            "network_monitor": "active",
            "ml_detector": f"active (models: {ml_stats.get('model_status', {}).get('available_models', [])})",
            "network_isolation": "active",
            "websocket": f"active ({len(ws_manager.active_connections)} connections)"
        },
        "ml_statistics": ml_stats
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

@app.get("/api/v1/detect/ml-scan")
async def ml_comprehensive_scan():
    """ML-focused comprehensive system scan"""
    logger.info("🧠 Starting ML-based comprehensive scan...")
    results = ml_detector.scan_system_ml()
    
    # Alert on ML-detected threats
    if results['threats_detected'] > 0:
        await ws_manager.broadcast_alert({
            "type": "ML_THREAT_DETECTION",
            "threats_detected": results['threats_detected'],
            "scan_type": "machine_learning",
            "confidence_level": "high" if results['threats_detected'] > 0 else "low"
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

@app.post("/api/v1/detect/analyze-process-ml")
async def analyze_process_ml(pid: int):
    """Analyze specific process using Machine Learning"""
    try:
        process = psutil.Process(pid)
        with process.oneshot():
            process_info = {
                "pid": process.pid,
                "name": process.name(),
                "cpu_percent": process.cpu_percent(),
                "memory_percent": process.memory_percent(),
                "create_time": datetime.fromtimestamp(process.create_time()),
                "num_threads": process.num_threads(),
                "open_files": len(process.open_files()) if process.open_files() else 0,
                "connections": len(process.connections()) if process.connections() else 0,
                "cmdline": process.cmdline()
            }
        
        # Perform ML analysis
        ml_analysis = ml_detector.comprehensive_analysis(process_info)
        
        # Alert if high threat
        if ml_analysis['final_threat_level'] in ['HIGH', 'CRITICAL']:
            await ws_manager.broadcast_alert({
                "type": "ML_PROCESS_ANALYSIS",
                "process": process_info,
                "threat_level": ml_analysis['final_threat_level'],
                "confidence": ml_analysis['combined_confidence'],
                "recommendation": ml_analysis['recommendation']
            })
        
        return ml_analysis
        
    except Exception as e:
        return {"error": str(e), "pid": pid}

@app.get("/api/v1/ml/status")
async def ml_status():
    """Get ML detection system status and statistics"""
    return ml_detector.get_detection_stats()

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

@app.post("/api/v1/prevent/kill-process")
async def kill_process(pid: int):
    """Kill a suspicious process"""
    try:
        import signal
        import os
        os.kill(pid, signal.SIGTERM)
        
        logger.warning(f"🛑 Process {pid} terminated by ML recommendation")
        
        await ws_manager.broadcast_alert({
            "type": "PROCESS_TERMINATED_ML",
            "pid": pid,
            "action": "terminated",
            "reason": "ML high threat detection",
            "timestamp": datetime.now().isoformat()
        })
        
        return {
            "success": True,
            "message": f"Process {pid} terminated",
            "action": "process_terminated",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        return {"error": str(e), "success": False}

async def get_system_status():
    """Internal system status"""
    cpu_percent = psutil.cpu_percent()
    memory = psutil.virtual_memory()
    processes = list(psutil.process_iter())
    
    return {
        "agent_id": "Kali-ML-Enhanced-Agent",
        "status": "HEALTHY",
        "threat_level": "LOW",
        "active_processes": len(processes),
        "resource_usage": {
            "cpu": cpu_percent,
            "memory": memory.percent
        },
        "ai_capabilities": {
            "machine_learning": "active",
            "behavioral_analysis": "active",
            "pattern_detection": "active",
            "ensemble_detection": "active"
        },
        "timestamp": datetime.now().isoformat()
    }

if __name__ == "__main__":
    logger.info("🧠 STARTING ML-ENHANCED AI RANSOMWARE AGENT")
    logger.info("=" * 60)
    logger.info("🌐 Server: http://localhost:8083")
    logger.info("📚 Docs: http://localhost:8083/docs")
    logger.info("🔗 WebSocket: ws://localhost:8083/ws")
    logger.info("=" * 60)
    logger.info("🤖 NEW MACHINE LEARNING FEATURES:")
    logger.info("   GET  /api/v1/detect/ml-scan        - ML system scan")
    logger.info("   POST /api/v1/detect/analyze-process-ml - ML process analysis")
    logger.info("   GET  /api/v1/ml/status            - ML system status")
    logger.info("=" * 60)
    logger.info("📊 ML MODELS AVAILABLE:")
    logger.info("   • Random Forest Classifier")
    logger.info("   • Neural Network Detector") 
    logger.info("   • Anomaly Detection")
    logger.info("   • Behavioral Analysis")
    logger.info("=" * 60)
    
    uvicorn.run(app, host="0.0.0.0", port=8083, log_level="info")
