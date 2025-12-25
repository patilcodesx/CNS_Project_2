#!/usr/bin/env python3
"""
FINAL Enhanced AI Ransomware Agent - Port 8081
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
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("FinalEnhancedAgent")

# ==================== COMPONENTS ====================

class ProcessDetector:
    def __init__(self):
        self.suspicious_names = ['crypto', 'encrypt', 'ransom', 'locker', 'bitcoin']
        
    def analyze_process(self, pid):
        try:
            process = psutil.Process(pid)
            with process.oneshot():
                info = {
                    "pid": process.pid, "name": process.name(),
                    "cpu_percent": process.cpu_percent(),
                    "memory_percent": process.memory_percent(),
                    "create_time": datetime.fromtimestamp(process.create_time()).isoformat()
                }
            
            threat_score = 0.0
            process_name = info['name'].lower()
            
            # Check suspicious names
            if any(pattern in process_name for pattern in self.suspicious_names):
                threat_score += 0.6
                logger.warning(f"🚨 Suspicious process name: {process_name}")
            
            # Check high resource usage
            if info['cpu_percent'] > 70:
                threat_score += 0.3
            
            threat_level = "CRITICAL" if threat_score > 0.7 else "HIGH" if threat_score > 0.5 else "MEDIUM" if threat_score > 0.3 else "LOW"
            
            return {
                "process_info": info, 
                "threat_score": round(threat_score, 2), 
                "threat_level": threat_level,
                "timestamp": datetime.now().isoformat()
            }
        except Exception as e:
            return {"error": str(e)}

    def scan_all_processes(self):
        results = []
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                analysis = self.analyze_process(proc.info['pid'])
                if analysis.get('threat_score', 0) > 0.1:  # Lower threshold to see more results
                    results.append(analysis)
            except:
                continue
        return results

class RansomwareFileHandler(FileSystemEventHandler):
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.suspicious_patterns = ['.encrypted', '.locked', '.crypto', '.ransom', '.locky']
        
    def on_created(self, event):
        if not event.is_directory:
            filename = event.src_path.lower()
            for pattern in self.suspicious_patterns:
                if pattern in filename:
                    logger.warning(f"🚨 SUSPICIOUS FILE CREATED: {event.src_path}")
                    self.alert_callback({
                        "type": "SUSPICIOUS_FILE",
                        "file_path": event.src_path,
                        "pattern": pattern,
                        "threat_level": "HIGH",
                        "timestamp": datetime.now().isoformat()
                    })
                    break

class FileMonitor:
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.observer = Observer()
        
    def start(self):
        # Monitor key directories
        paths = [
            os.path.expanduser("~/Documents"),
            os.path.expanduser("~/Desktop"),
            os.path.expanduser("~/Downloads")
        ]
        
        for path in paths:
            if os.path.exists(path):
                self.observer.schedule(RansomwareFileHandler(self.alert_callback), path, recursive=True)
                logger.info(f"📁 Monitoring: {path}")
        
        self.observer.start()
        logger.info("✅ File monitoring STARTED")
    
    def stop(self):
        self.observer.stop()
        self.observer.join()
        logger.info("🛑 File monitoring STOPPED")

class WebSocketManager:
    def __init__(self):
        self.connections = []
    
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.connections.append(websocket)
        logger.info("🔗 WebSocket connected")
    
    def disconnect(self, websocket: WebSocket):
        self.connections.remove(websocket)
        logger.info("🔌 WebSocket disconnected")
    
    async def broadcast(self, message: Dict):
        for connection in self.connections:
            try:
                await connection.send_text(json.dumps(message))
            except:
                self.connections.remove(connection)

# ==================== FASTAPI APP ====================

process_detector = ProcessDetector()
file_monitor = None
ws_manager = WebSocketManager()

def file_alert_callback(alert_data):
    logger.warning(f"🚨 FILE ALERT: {alert_data['file_path']}")
    asyncio.create_task(ws_manager.broadcast(alert_data))

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    global file_monitor
    file_monitor = FileMonitor(file_alert_callback)
    file_monitor.start()
    logger.info("🎯 FINAL Enhanced Agent STARTED on port 8081")
    yield
    # Shutdown
    if file_monitor:
        file_monitor.stop()
    logger.info("🛑 FINAL Enhanced Agent STOPPED")

app = FastAPI(title="AI Ransomware Agent - FINAL", version="4.0.0", lifespan=lifespan)

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)

@app.get("/")
async def root():
    return {
        "message": "🛡️ FINAL Enhanced AI Ransomware Agent - ACTIVE",
        "status": "operational", 
        "port": 8081,
        "features": ["File Monitoring", "Process Detection", "Real-time Alerts"]
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "file_monitor": "active",
            "process_detector": "active", 
            "websocket": "active"
        }
    }

@app.get("/api/v1/status")
async def system_status():
    cpu = psutil.cpu_percent()
    memory = psutil.virtual_memory()
    return {
        "agent_id": "Kali-Final-Agent",
        "status": "HEALTHY",
        "threat_level": "LOW", 
        "resource_usage": {"cpu": cpu, "memory": memory.percent},
        "timestamp": datetime.now().isoformat()
    }

@app.get("/api/v1/detect/scan-all")
async def scan_all_processes():
    """Scan ALL processes for threats"""
    results = process_detector.scan_all_processes()
    
    # Send alerts for high threat processes
    for result in results:
        if result.get('threat_level') in ['HIGH', 'CRITICAL']:
            await ws_manager.broadcast({
                "type": "HIGH_THREAT_PROCESS",
                "process": result.get('process_info', {}),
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

@app.post("/api/v1/detect/scan-process")
async def scan_process(pid: int):
    result = process_detector.analyze_process(pid)
    
    # Alert if high threat
    if result.get('threat_level') in ['HIGH', 'CRITICAL']:
        await ws_manager.broadcast({
            "type": "PROCESS_ALERT", 
            "process": result.get('process_info', {}),
            "threat_level": result.get('threat_level')
        })
    
    return result

if __name__ == "__main__":
    logger.info("🚀 STARTING FINAL Enhanced Agent on http://localhost:8081")
    logger.info("📋 Available endpoints:")
    logger.info("   GET  /api/v1/detect/scan-all")
    logger.info("   POST /api/v1/detect/scan-process?pid=<pid>") 
    logger.info("   WS   /ws (Real-time alerts)")
    logger.info("   GET  /docs (API Documentation)")
    
    uvicorn.run(app, host="0.0.0.0", port=8081)
