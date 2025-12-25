#!/usr/bin/env python3
"""
WORKING Enhanced AI Ransomware Agent - All in One
"""
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, BackgroundTasks
import uvicorn
import psutil
import logging
import asyncio
import json
import os
import re
import time
from datetime import datetime
from typing import Dict, List
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("WorkingEnhancedAgent")

app = FastAPI(title="AI Ransomware Agent - Working Enhanced", version="3.0.0")

# ==================== DETECTION MODULES ====================

class ProcessDetector:
    def __init__(self):
        self.suspicious_process_names = [
            'crypto', 'encrypt', 'ransom', 'locker', 'bitcoin',
            'wallet', 'decrypt', 'payment', 'recover', 'tor'
        ]
        
    def analyze_process(self, pid):
        try:
            process = psutil.Process(pid)
            with process.oneshot():
                process_info = {
                    "pid": process.pid,
                    "name": process.name(),
                    "exe": process.exe(),
                    "cmdline": process.cmdline(),
                    "cpu_percent": process.cpu_percent(),
                    "memory_percent": process.memory_percent(),
                    "create_time": datetime.fromtimestamp(process.create_time()),
                    "status": process.status()
                }
            
            threat_score = self._calculate_threat_score(process_info)
            
            return {
                "process_info": process_info,
                "threat_score": threat_score,
                "threat_level": self._get_threat_level(threat_score),
                "timestamp": datetime.now().isoformat()
            }
            
        except Exception as e:
            return {"error": str(e)}
    
    def _calculate_threat_score(self, process_info):
        score = 0.0
        process_name = process_info['name'].lower()
        
        # Suspicious name
        if any(pattern in process_name for pattern in self.suspicious_process_names):
            score += 0.4
        
        # High CPU
        if process_info['cpu_percent'] > 80:
            score += 0.2
        
        # Young process
        process_age = (datetime.now() - process_info['create_time']).total_seconds()
        if process_age < 60:
            score += 0.2
        
        return min(1.0, score)
    
    def _get_threat_level(self, score):
        if score > 0.7: return "CRITICAL"
        elif score > 0.5: return "HIGH" 
        elif score > 0.3: return "MEDIUM"
        else: return "LOW"
    
    def scan_all_processes(self):
        results = []
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                analysis = self.analyze_process(proc.info['pid'])
                if analysis.get('threat_score', 0) > 0.3:
                    results.append(analysis)
            except:
                continue
        return results

class RansomwareFileHandler(FileSystemEventHandler):
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.suspicious_patterns = ['.encrypted', '.locked', '.crypto', '.ransom']
        
    def on_modified(self, event):
        if not event.is_directory:
            self._analyze_file_event(event.src_path, "MODIFIED")
    
    def on_created(self, event):
        if not event.is_directory:
            self._analyze_file_event(event.src_path, "CREATED")
    
    def _analyze_file_event(self, file_path, event_type):
        try:
            filename = os.path.basename(file_path).lower()
            for pattern in self.suspicious_patterns:
                if pattern in filename:
                    self.alert_callback({
                        "type": "SUSPICIOUS_FILE",
                        "file_path": file_path,
                        "event_type": event_type,
                        "pattern": pattern,
                        "threat_level": "HIGH",
                        "timestamp": datetime.now().isoformat()
                    })
                    break
        except Exception as e:
            logger.error(f"File analysis error: {e}")

class FileMonitor:
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.observer = Observer()
        self.handler = RansomwareFileHandler(alert_callback)
        
    def start(self):
        paths = [
            os.path.expanduser("~/Documents"),
            os.path.expanduser("~/Desktop"), 
            os.path.expanduser("~/Downloads")
        ]
        for path in paths:
            if os.path.exists(path):
                self.observer.schedule(self.handler, path, recursive=True)
                logger.info(f"📁 Monitoring: {path}")
        self.observer.start()
        logger.info("🔄 File monitoring started")
    
    def stop(self):
        self.observer.stop()
        self.observer.join()
        logger.info("🛑 File monitoring stopped")

# ==================== WEB SOCKET MANAGER ====================

class WebSocketManager:
    def __init__(self):
        self.active_connections = []
    
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info("🔗 WebSocket connected")
    
    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
        logger.info("🔌 WebSocket disconnected")
    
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

# ==================== GLOBAL COMPONENTS ====================

process_detector = ProcessDetector()
file_monitor = None
ws_manager = WebSocketManager()

def file_alert_callback(alert_data):
    logger.warning(f"🚨 FILE ALERT: {alert_data}")
    asyncio.create_task(ws_manager.broadcast_alert(alert_data))

# ==================== FASTAPI ROUTES ====================

@app.on_event("startup")
async def startup_event():
    global file_monitor
    file_monitor = FileMonitor(file_alert_callback)
    file_monitor.start()
    logger.info("🛡️ Working Enhanced Agent Started")

@app.on_event("shutdown")
async def shutdown_event():
    if file_monitor:
        file_monitor.stop()
    logger.info("🛑 Working Enhanced Agent Stopped")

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
        "message": "🛡️ WORKING Enhanced AI Ransomware Agent",
        "status": "operational",
        "version": "3.0.0",
        "features": [
            "Real-time File Monitoring",
            "Process Behavior Analysis", 
            "WebSocket Alerts",
            "Threat Detection"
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
        }
    }

@app.post("/api/v1/detect/scan-process")
async def scan_process(pid: int):
    result = process_detector.analyze_process(pid)
    
    if result.get('threat_level') in ['HIGH', 'CRITICAL']:
        await ws_manager.broadcast_alert({
            "type": "SUSPICIOUS_PROCESS",
            "process_info": result.get('process_info', {}),
            "threat_level": result.get('threat_level')
        })
    
    return result

@app.get("/api/v1/detect/scan-all")
async def scan_all_processes():
    results = process_detector.scan_all_processes()
    
    for result in results:
        if result.get('threat_level') in ['HIGH', 'CRITICAL']:
            await ws_manager.broadcast_alert({
                "type": "SUSPICIOUS_PROCESS",
                "process_info": result.get('process_info', {}),
                "threat_level": result.get('threat_level')
            })
    
    return {
        "scan_timestamp": datetime.now().isoformat(),
        "total_processes_scanned": len(results),
        "suspicious_processes": results,
        "critical_count": len([r for r in results if r.get('threat_level') == 'CRITICAL']),
        "high_count": len([r for r in results if r.get('threat_level') == 'HIGH'])
    }

@app.post("/api/v1/prevent/kill-process")
async def kill_process(pid: int):
    try:
        import signal
        import os
        os.kill(pid, signal.SIGTERM)
        logger.warning(f"🛑 Process {pid} terminated")
        return {
            "success": True,
            "message": f"Process {pid} terminated",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        return {"error": str(e), "success": False}

async def get_system_status():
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
        }
    }

if __name__ == "__main__":
    logger.info("🚀 STARTING WORKING Enhanced AI Ransomware Agent")
    logger.info("🌐 Server: http://localhost:8080")
    logger.info("📋 Endpoints:")
    logger.info("   GET  /api/v1/detect/scan-all")
    logger.info("   POST /api/v1/detect/scan-process?pid=<pid>")
    logger.info("   WS   /ws (Real-time alerts)")
    logger.info("   GET  /docs (API Documentation)")
    
    uvicorn.run(app, host="0.0.0.0", port=8080)
