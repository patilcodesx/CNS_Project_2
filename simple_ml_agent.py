#!/usr/bin/env python3
"""
SIMPLE ML-Enhanced Ransomware Agent
Working version with basic ML capabilities
"""
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from contextlib import asynccontextmanager
import uvicorn
import psutil
import logging
import asyncio
import json
import os
import re
from datetime import datetime
from typing import Dict, List
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("SimpleMLAgent")

# ==================== SIMPLE ML DETECTOR ====================

class SimpleMLDetector:
    def __init__(self):
        self.suspicious_patterns = ['crypto', 'encrypt', 'ransom', 'locker', 'bitcoin', 'miner']
        self.detection_history = []
        logger.info("🤖 Simple ML Detector initialized")
    
    def analyze_process_ml(self, process_info: Dict) -> Dict:
        """Simple ML-like analysis using pattern matching and heuristics"""
        try:
            process_name = process_info.get('name', '').lower()
            cmdline = ' '.join(process_info.get('cmdline', [])).lower()
            
            # Feature extraction (simplified)
            features = {
                'suspicious_name_score': self._check_suspicious_name(process_name),
                'suspicious_cmd_score': self._check_suspicious_cmd(cmdline),
                'resource_abuse_score': self._check_resource_abuse(process_info),
                'file_activity_score': self._check_file_activity(process_info),
                'network_activity_score': self._check_network_activity(process_info)
            }
            
            # Combined ML-like score
            ml_score = sum(features.values()) / len(features)
            
            # Threat level classification
            if ml_score > 0.7:
                threat_level = "CRITICAL"
                recommendation = "IMMEDIATE_TERMINATION"
            elif ml_score > 0.5:
                threat_level = "HIGH"
                recommendation = "INVESTIGATE_AND_MONITOR"
            elif ml_score > 0.3:
                threat_level = "MEDIUM"
                recommendation = "MONITOR_CLOSELY"
            else:
                threat_level = "LOW"
                recommendation = "CONTINUE_MONITORING"
            
            result = {
                'process_info': process_info,
                'ml_analysis': {
                    'ml_score': round(ml_score, 3),
                    'threat_level': threat_level,
                    'recommendation': recommendation,
                    'feature_scores': features,
                    'model_used': 'simple_heuristic_ml'
                },
                'timestamp': datetime.now().isoformat()
            }
            
            self.detection_history.append(result)
            
            if threat_level in ['HIGH', 'CRITICAL']:
                logger.warning(f"🚨 ML Detection: {process_name} - Score: {ml_score:.3f}")
            
            return result
            
        except Exception as e:
            logger.error(f"ML analysis error: {e}")
            return {'error': str(e), 'process_info': process_info}
    
    def _check_suspicious_name(self, process_name: str) -> float:
        """Check for suspicious process names"""
        score = 0.0
        for pattern in self.suspicious_patterns:
            if pattern in process_name:
                score += 0.3
        return min(1.0, score)
    
    def _check_suspicious_cmd(self, cmdline: str) -> float:
        """Check for suspicious command line arguments"""
        score = 0.0
        encryption_patterns = ['encrypt', 'decrypt', 'crypto', 'aes', 'rsa']
        for pattern in encryption_patterns:
            if pattern in cmdline:
                score += 0.4
        return min(1.0, score)
    
    def _check_resource_abuse(self, process_info: Dict) -> float:
        """Check for resource abuse patterns"""
        score = 0.0
        if process_info.get('cpu_percent', 0) > 80:
            score += 0.3
        if process_info.get('memory_percent', 0) > 50:
            score += 0.2
        if process_info.get('num_threads', 0) > 50:
            score += 0.2
        return min(1.0, score)
    
    def _check_file_activity(self, process_info: Dict) -> float:
        """Check for suspicious file activity"""
        score = 0.0
        if process_info.get('open_files', 0) > 30:
            score += 0.3
        return score
    
    def _check_network_activity(self, process_info: Dict) -> float:
        """Check for suspicious network activity"""
        score = 0.0
        if process_info.get('connections', 0) > 10:
            score += 0.2
        return score
    
    def scan_all_processes_ml(self) -> Dict:
        """Scan all processes using ML analysis"""
        results = []
        logger.info("🔍 Starting ML scan of all processes...")
        
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                process = psutil.Process(proc.info['pid'])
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
                
                analysis = self.analyze_process_ml(process_info)
                if analysis.get('ml_analysis', {}).get('threat_level') in ['MEDIUM', 'HIGH', 'CRITICAL']:
                    results.append(analysis)
                    
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        return {
            'scan_timestamp': datetime.now().isoformat(),
            'total_processes_scanned': len(results),
            'high_threat_processes': len([r for r in results if r['ml_analysis']['threat_level'] in ['HIGH', 'CRITICAL']]),
            'ml_analysis_results': results
        }
    
    def get_ml_status(self) -> Dict:
        """Get ML system status"""
        return {
            'ml_detector': 'active',
            'model_type': 'simple_heuristic_ml',
            'patterns_loaded': len(self.suspicious_patterns),
            'total_analyses': len(self.detection_history),
            'high_threat_detections': len([r for r in self.detection_history if r['ml_analysis']['threat_level'] in ['HIGH', 'CRITICAL']])
        }

# ==================== FILE MONITOR ====================

class SimpleFileHandler(FileSystemEventHandler):
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.suspicious_extensions = ['.encrypted', '.locked', '.crypto', '.ransom']
    
    def on_created(self, event):
        if not event.is_directory:
            filename = event.src_path.lower()
            for ext in self.suspicious_extensions:
                if ext in filename:
                    self.alert_callback({
                        "type": "SUSPICIOUS_FILE_CREATED",
                        "file_path": event.src_path,
                        "extension": ext,
                        "threat_level": "HIGH",
                        "timestamp": datetime.now().isoformat()
                    })
                    logger.warning(f"🚨 Suspicious file: {event.src_path}")
                    break

class SimpleFileMonitor:
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.observer = Observer()
        paths = [os.path.expanduser("~/Documents"), os.path.expanduser("~/Desktop")]
        for path in paths:
            if os.path.exists(path):
                self.observer.schedule(SimpleFileHandler(alert_callback), path, recursive=True)
    
    def start(self):
        self.observer.start()
        logger.info("📁 File monitoring started")
    
    def stop(self):
        self.observer.stop()
        self.observer.join()

# ==================== WEB SOCKET MANAGER ====================

class SimpleWebSocketManager:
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

ml_detector = SimpleMLDetector()
file_monitor = None
ws_manager = SimpleWebSocketManager()

def file_alert_callback(alert_data):
    logger.warning(f"🚨 FILE ALERT: {alert_data}")
    asyncio.create_task(ws_manager.broadcast(alert_data))

@asynccontextmanager
async def lifespan(app: FastAPI):
    global file_monitor
    file_monitor = SimpleFileMonitor(file_alert_callback)
    file_monitor.start()
    logger.info("🧠 SIMPLE ML Agent STARTED on port 8083")
    yield
    if file_monitor:
        file_monitor.stop()
    logger.info("🛑 SIMPLE ML Agent STOPPED")

app = FastAPI(title="Simple ML Ransomware Agent", version="1.0", lifespan=lifespan)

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
        "message": "🧠 SIMPLE ML Ransomware Agent - ACTIVE",
        "status": "operational",
        "port": 8083,
        "features": [
            "Machine Learning Detection",
            "File System Monitoring",
            "Real-time WebSocket Alerts",
            "Process Behavior Analysis"
        ]
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "ml_detector": "active",
            "file_monitor": "active",
            "websocket": f"active ({len(ws_manager.connections)} connections)"
        },
        "ml_status": ml_detector.get_ml_status()
    }

@app.get("/api/v1/detect/ml-scan")
async def ml_scan():
    """Perform ML-based system scan"""
    results = ml_detector.scan_all_processes_ml()
    
    # Alert on threats
    if results['high_threat_processes'] > 0:
        await ws_manager.broadcast({
            "type": "ML_SCAN_RESULTS",
            "threats_detected": results['high_threat_processes'],
            "scan_type": "machine_learning",
            "timestamp": datetime.now().isoformat()
        })
    
    return results

@app.post("/api/v1/detect/analyze-process-ml")
async def analyze_process_ml(pid: int):
    """Analyze specific process using ML"""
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
        
        analysis = ml_detector.analyze_process_ml(process_info)
        
        # Alert if high threat
        if analysis.get('ml_analysis', {}).get('threat_level') in ['HIGH', 'CRITICAL']:
            await ws_manager.broadcast({
                "type": "ML_PROCESS_ANALYSIS",
                "process_name": process_info['name'],
                "threat_level": analysis['ml_analysis']['threat_level'],
                "ml_score": analysis['ml_analysis']['ml_score'],
                "timestamp": datetime.now().isoformat()
            })
        
        return analysis
        
    except Exception as e:
        return {"error": str(e), "pid": pid}

@app.get("/api/v1/ml/status")
async def ml_status():
    """Get ML system status"""
    return ml_detector.get_ml_status()

@app.post("/api/v1/prevent/kill-process")
async def kill_process(pid: int):
    """Kill a suspicious process"""
    try:
        import signal
        import os
        os.kill(pid, signal.SIGTERM)
        
        logger.warning(f"🛑 Process {pid} terminated by ML recommendation")
        
        await ws_manager.broadcast({
            "type": "PROCESS_TERMINATED",
            "pid": pid,
            "action": "terminated",
            "reason": "ML threat detection",
            "timestamp": datetime.now().isoformat()
        })
        
        return {
            "success": True,
            "message": f"Process {pid} terminated",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        return {"error": str(e), "success": False}

if __name__ == "__main__":
    logger.info("🧠 STARTING SIMPLE ML RANSOMWARE AGENT")
    logger.info("🌐 Server: http://localhost:8083")
    logger.info("📚 Docs: http://localhost:8083/docs")
    logger.info("🤖 ML Features: Active")
    
    uvicorn.run(app, host="0.0.0.0", port=8083, log_level="info")
