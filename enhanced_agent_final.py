#!/usr/bin/env python3
"""
ENHANCED AI RANSOMWARE AGENT - FINAL WORKING VERSION
Port: 8081 (to avoid conflicts)
"""
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request
from contextlib import asynccontextmanager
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
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('agent.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("EnhancedRansomwareAgent")

# ==================== DETECTION MODULES ====================

class AdvancedProcessDetector:
    """Enhanced process detection with behavioral analysis"""
    
    def __init__(self):
        self.suspicious_process_names = [
            'crypto', 'encrypt', 'ransom', 'locker', 'bitcoin',
            'wallet', 'decrypt', 'payment', 'recover', 'tor',
            'miner', 'mining', 'coin', 'bitcoin'
        ]
        self.suspicious_cmd_patterns = [
            r'encrypt', r'crypto', r'ransom', r'\.encrypted',
            r'--encrypt', r'-e', r'--crypto', r'miner'
        ]
        self.process_history = {}
        
    def analyze_process(self, pid):
        """Comprehensive process analysis with threat scoring"""
        try:
            process = psutil.Process(pid)
            process_info = self._get_process_info(process)
            threat_score = self._calculate_threat_score(process_info)
            
            result = {
                "process_info": process_info,
                "threat_score": threat_score,
                "threat_level": self._get_threat_level(threat_score),
                "timestamp": datetime.now().isoformat(),
                "recommended_action": self._get_recommended_action(threat_score)
            }
            
            # Log high threat processes
            if threat_score > 0.5:
                logger.warning(f"🚨 High threat process detected: {process_info['name']} (PID: {pid}, Score: {threat_score})")
            
            return result
            
        except psutil.NoSuchProcess:
            return {"error": "Process not found", "pid": pid}
        except Exception as e:
            logger.error(f"Error analyzing process {pid}: {e}")
            return {"error": str(e), "pid": pid}
    
    def _get_process_info(self, process):
        """Get detailed process information"""
        with process.oneshot():
            try:
                cmdline = process.cmdline()
            except:
                cmdline = []
                
            try:
                open_files = len(process.open_files()) if process.open_files() else 0
            except:
                open_files = 0
                
            try:
                connections = len(process.connections()) if process.connections() else 0
            except:
                connections = 0
        
        return {
            "pid": process.pid,
            "name": process.name(),
            "exe": process.exe() if process.exe() else "Unknown",
            "cmdline": cmdline,
            "cpu_percent": process.cpu_percent(),
            "memory_percent": process.memory_percent(),
            "create_time": datetime.fromtimestamp(process.create_time()).isoformat(),
            "status": process.status(),
            "username": process.username(),
            "num_threads": process.num_threads(),
            "open_files": open_files,
            "connections": connections
        }
    
    def _calculate_threat_score(self, process_info):
        """Calculate comprehensive threat score (0.0 - 1.0)"""
        score = 0.0
        
        # 1. Suspicious process name (40% weight)
        process_name = process_info['name'].lower()
        if any(pattern in process_name for pattern in self.suspicious_process_names):
            score += 0.4
            logger.info(f"⚠️ Suspicious process name: {process_name}")
        
        # 2. Suspicious command line (30% weight)
        cmdline = ' '.join(process_info['cmdline']).lower()
        for pattern in self.suspicious_cmd_patterns:
            if re.search(pattern, cmdline):
                score += 0.3
                logger.info(f"⚠️ Suspicious command line: {cmdline}")
                break
        
        # 3. High resource usage (20% weight)
        if process_info['cpu_percent'] > 80:
            score += 0.2
        if process_info['memory_percent'] > 50:
            score += 0.1
        
        # 4. Many open files - potential encryption (15% weight)
        if process_info['open_files'] > 50:
            score += 0.15
        
        # 5. Young process with high activity (15% weight)
        process_age = (datetime.now() - datetime.fromisoformat(process_info['create_time'])).total_seconds()
        if process_age < 60 and (process_info['open_files'] > 10 or process_info['cpu_percent'] > 50):
            score += 0.15
        
        return min(1.0, round(score, 2))
    
    def _get_threat_level(self, score):
        if score > 0.7:
            return "CRITICAL"
        elif score > 0.5:
            return "HIGH" 
        elif score > 0.3:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _get_recommended_action(self, score):
        if score > 0.7:
            return "IMMEDIATE_TERMINATION"
        elif score > 0.5:
            return "INVESTIGATE_AND_MONITOR"
        elif score > 0.3:
            return "MONITOR_CLOSELY"
        else:
            return "NO_ACTION"
    
    def scan_all_processes(self):
        """Scan all running processes for threats"""
        results = []
        logger.info("🔍 Scanning all running processes...")
        
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                analysis = self.analyze_process(proc.info['pid'])
                if 'error' not in analysis:
                    results.append(analysis)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        # Sort by threat score (highest first)
        results.sort(key=lambda x: x.get('threat_score', 0), reverse=True)
        return results

class RansomwareFileHandler(FileSystemEventHandler):
    """File system event handler for ransomware detection"""
    
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.suspicious_patterns = [
            '.encrypted', '.locked', '.crypto', '.ransom', 
            '.locky', '.cerber', '.cryptolocker', '.cryptowall'
        ]
        self.rapid_changes = {}
        self.alert_count = 0
        
    def on_modified(self, event):
        if not event.is_directory:
            self._analyze_file_event(event.src_path, "MODIFIED")
    
    def on_created(self, event):
        if not event.is_directory:
            self._analyze_file_event(event.src_path, "CREATED")
    
    def on_deleted(self, event):
        if not event.is_directory:
            self._analyze_file_event(event.src_path, "DELETED")
    
    def _analyze_file_event(self, file_path, event_type):
        """Analyze file events for ransomware patterns"""
        try:
            filename = os.path.basename(file_path).lower()
            
            # Check for suspicious file extensions
            for pattern in self.suspicious_patterns:
                if pattern in filename:
                    self.alert_count += 1
                    alert_data = {
                        "type": "SUSPICIOUS_FILE_DETECTED",
                        "file_path": file_path,
                        "event_type": event_type,
                        "pattern": pattern,
                        "threat_level": "HIGH",
                        "alert_count": self.alert_count,
                        "timestamp": datetime.now().isoformat()
                    }
                    
                    logger.warning(f"🚨 SUSPICIOUS FILE: {file_path} (Pattern: {pattern})")
                    self.alert_callback(alert_data)
                    return
            
            # Check for rapid modifications (encryption pattern)
            current_time = time.time()
            if file_path in self.rapid_changes:
                time_diff = current_time - self.rapid_changes[file_path]
                if time_diff < 2.0:  # Multiple changes within 2 seconds
                    self.alert_count += 1
                    alert_data = {
                        "type": "RAPID_FILE_CHANGES",
                        "file_path": file_path,
                        "event_type": event_type,
                        "changes_per_second": round(1/time_diff, 2),
                        "threat_level": "MEDIUM",
                        "alert_count": self.alert_count,
                        "timestamp": datetime.now().isoformat()
                    }
                    
                    logger.warning(f"⚠️ RAPID FILE CHANGES: {file_path} ({1/time_diff:.1f} changes/sec)")
                    self.alert_callback(alert_data)
            
            self.rapid_changes[file_path] = current_time
            
        except Exception as e:
            logger.error(f"Error analyzing file event {file_path}: {e}")

class FileSystemMonitor:
    """Real-time file system monitoring"""
    
    def __init__(self, alert_callback, watch_paths=None):
        self.alert_callback = alert_callback
        self.watch_paths = watch_paths or [
            os.path.expanduser("~/Documents"),
            os.path.expanduser("~/Desktop"), 
            os.path.expanduser("~/Downloads"),
            os.path.expanduser("~/Pictures")
        ]
        self.observer = Observer()
        self.handler = RansomwareFileHandler(alert_callback)
        self.is_running = False
        
    def start(self):
        """Start file system monitoring"""
        for path in self.watch_paths:
            if os.path.exists(path):
                self.observer.schedule(self.handler, path, recursive=True)
                logger.info(f"📁 Monitoring directory: {path}")
            else:
                logger.warning(f"Directory not found, skipping: {path}")
        
        self.observer.start()
        self.is_running = True
        logger.info("✅ File system monitoring STARTED")
    
    def stop(self):
        """Stop file system monitoring"""
        self.observer.stop()
        self.observer.join()
        self.is_running = False
        logger.info("🛑 File system monitoring STOPPED")

# ==================== WEB SOCKET MANAGER ====================

class WebSocketManager:
    """Manage WebSocket connections for real-time alerts"""
    
    def __init__(self):
        self.active_connections: List[WebSocket] = []
    
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info("🔗 WebSocket client connected")
    
    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
        logger.info("🔌 WebSocket client disconnected")
    
    async def broadcast_alert(self, alert_data: Dict):
        """Broadcast alert to all connected clients"""
        message = {
            "type": "SECURITY_ALERT",
            "timestamp": datetime.now().isoformat(),
            "data": alert_data
        }
        
        disconnected_connections = []
        for connection in self.active_connections:
            try:
                await connection.send_text(json.dumps(message))
            except Exception as e:
                logger.error(f"Error sending WebSocket message: {e}")
                disconnected_connections.append(connection)
        
        # Remove disconnected clients
        for connection in disconnected_connections:
            self.active_connections.remove(connection)

# ==================== FASTAPI APPLICATION ====================

# Global components
process_detector = AdvancedProcessDetector()
file_monitor = None
ws_manager = WebSocketManager()

def file_alert_callback(alert_data):
    """Callback for file system alerts"""
    logger.warning(f"🚨 FILE ALERT: {alert_data['file_path']}")
    # Broadcast alert via WebSocket
    asyncio.create_task(ws_manager.broadcast_alert(alert_data))

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan management"""
    # Startup
    global file_monitor
    
    logger.info("🛡️ Initializing Enhanced AI Ransomware Agent...")
    
    # Initialize file system monitoring
    file_monitor = FileSystemMonitor(file_alert_callback)
    file_monitor.start()
    
    logger.info("🎯 Enhanced AI Ransomware Agent STARTED successfully!")
    logger.info("🌐 Server running on: http://localhost:8081")
    logger.info("📚 API Documentation: http://localhost:8081/docs")
    
    yield
    
    # Shutdown
    if file_monitor:
        file_monitor.stop()
    logger.info("🛑 Enhanced AI Ransomware Agent STOPPED")

app = FastAPI(
    title="AI Ransomware Agent - Enhanced Detection",
    description="Real-time ransomware detection with file monitoring and process analysis",
    version="4.0.0",
    lifespan=lifespan
)

# ==================== API ENDPOINTS ====================

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint for real-time alerts"""
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep connection alive, wait for messages
            data = await websocket.receive_text()
            message = json.loads(data)
            
            # Handle client messages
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
    """Root endpoint with agent information"""
    return {
        "message": "🛡️ ENHANCED AI Ransomware Agent - ACTIVE",
        "status": "operational",
        "version": "4.0.0",
        "port": 8081,
        "features": [
            "Real-time File System Monitoring",
            "Advanced Process Behavior Analysis",
            "WebSocket Real-time Alerts",
            "Multi-layer Threat Detection",
            "Automated Threat Scoring"
        ],
        "endpoints": {
            "detection": "/api/v1/detect/*",
            "prevention": "/api/v1/prevent/*",
            "monitoring": "/api/v1/status",
            "websocket": "/ws"
        }
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "file_monitor": "active" if file_monitor and file_monitor.is_running else "inactive",
            "process_detector": "active",
            "websocket": f"active ({len(ws_manager.active_connections)} connections)"
        }
    }

@app.get("/api/v1/status")
async def system_status():
    """System status and metrics"""
    cpu_percent = psutil.cpu_percent()
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage('/')
    processes = list(psutil.process_iter())
    
    return {
        "agent_id": "Kali-Enhanced-Agent",
        "status": "HEALTHY",
        "threat_level": "LOW",
        "timestamp": datetime.now().isoformat(),
        "system_metrics": {
            "cpu_usage": cpu_percent,
            "memory_usage": memory.percent,
            "disk_usage": disk.percent,
            "active_processes": len(processes)
        },
        "monitoring": {
            "file_monitor": "active",
            "process_detector": "active",
            "websocket_alerts": "enabled"
        }
    }

@app.get("/api/v1/detect/scan-all")
async def scan_all_processes():
    """
    Scan all running processes for ransomware behavior
    Returns detailed analysis of suspicious processes
    """
    logger.info("🔄 Starting comprehensive process scan...")
    
    results = process_detector.scan_all_processes()
    suspicious_processes = [r for r in results if r.get('threat_score', 0) > 0.3]
    
    # Send alerts for high threat processes
    for process in suspicious_processes:
        if process.get('threat_level') in ['HIGH', 'CRITICAL']:
            await ws_manager.broadcast_alert({
                "type": "SUSPICIOUS_PROCESS_DETECTED",
                "process_info": process.get('process_info', {}),
                "threat_level": process.get('threat_level'),
                "threat_score": process.get('threat_score'),
                "recommended_action": process.get('recommended_action')
            })
    
    return {
        "scan_timestamp": datetime.now().isoformat(),
        "total_processes_scanned": len(results),
        "suspicious_processes_found": len(suspicious_processes),
        "suspicious_processes": suspicious_processes,
        "threat_summary": {
            "critical_count": len([r for r in results if r.get('threat_level') == 'CRITICAL']),
            "high_count": len([r for r in results if r.get('threat_level') == 'HIGH']),
            "medium_count": len([r for r in results if r.get('threat_level') == 'MEDIUM']),
            "low_count": len([r for r in results if r.get('threat_level') == 'LOW'])
        }
    }

@app.post("/api/v1/detect/scan-process")
async def scan_specific_process(pid: int):
    """
    Scan a specific process by PID
    """
    logger.info(f"🔍 Scanning process PID: {pid}")
    
    result = process_detector.analyze_process(pid)
    
    # Send alert if high threat
    if result.get('threat_level') in ['HIGH', 'CRITICAL']:
        await ws_manager.broadcast_alert({
            "type": "HIGH_THREAT_PROCESS_SCANNED",
            "process_info": result.get('process_info', {}),
            "threat_level": result.get('threat_level'),
            "threat_score": result.get('threat_score'),
            "recommended_action": result.get('recommended_action')
        })
    
    return result

@app.post("/api/v1/prevent/kill-process")
async def kill_process(pid: int):
    """
    Terminate a suspicious process
    """
    try:
        import signal
        import os
        
        process_name = "Unknown"
        try:
            process = psutil.Process(pid)
            process_name = process.name()
        except:
            pass
        
        os.kill(pid, signal.SIGTERM)
        
        # Log the action
        logger.warning(f"🛑 PROCESS TERMINATED: {process_name} (PID: {pid})")
        
        # Broadcast termination alert
        await ws_manager.broadcast_alert({
            "type": "PROCESS_TERMINATED",
            "pid": pid,
            "process_name": process_name,
            "action": "terminated",
            "timestamp": datetime.now().isoformat()
        })
        
        return {
            "success": True,
            "message": f"Process {process_name} (PID: {pid}) terminated successfully",
            "action": "process_terminated",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        logger.error(f"Failed to terminate process {pid}: {e}")
        return {
            "success": False,
            "error": str(e),
            "pid": pid
        }

@app.get("/api/v1/monitor/file-alerts")
async def get_file_alerts():
    """Get recent file monitoring alerts (mock endpoint)"""
    return {
        "message": "File alerts are sent via WebSocket in real-time",
        "websocket_endpoint": "/ws",
        "monitored_directories": file_monitor.watch_paths if file_monitor else []
    }

async def get_system_status():
    """Internal function to get system status"""
    cpu_percent = psutil.cpu_percent()
    memory = psutil.virtual_memory()
    processes = list(psutil.process_iter())
    
    return {
        "agent_id": "Kali-Enhanced-Agent",
        "status": "HEALTHY",
        "threat_level": "LOW",
        "active_processes": len(processes),
        "resource_usage": {
            "cpu": cpu_percent,
            "memory": memory.percent
        },
        "timestamp": datetime.now().isoformat()
    }

if __name__ == "__main__":
    logger.info("🚀 STARTING ENHANCED AI RANSOMWARE AGENT")
    logger.info("=" * 50)
    logger.info("🌐 Server: http://localhost:8081")
    logger.info("📚 Docs: http://localhost:8081/docs")
    logger.info("🔗 WebSocket: ws://localhost:8081/ws")
    logger.info("=" * 50)
    logger.info("📋 AVAILABLE ENDPOINTS:")
    logger.info("   GET  /api/v1/detect/scan-all    - Scan all processes")
    logger.info("   POST /api/v1/detect/scan-process - Scan specific process")
    logger.info("   POST /api/v1/prevent/kill-process - Terminate process")
    logger.info("   GET  /api/v1/status             - System status")
    logger.info("   WS   /ws                        - Real-time alerts")
    logger.info("=" * 50)
    
    uvicorn.run(app, host="0.0.0.0", port=8081, log_level="info")
EOFcat > ~/cns-ai-ransomware-agent/enhanced_agent_final.py << 'EOF'
#!/usr/bin/env python3
"""
ENHANCED AI RANSOMWARE AGENT - FINAL WORKING VERSION
Port: 8081 (to avoid conflicts)
"""
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request
from contextlib import asynccontextmanager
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
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('agent.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("EnhancedRansomwareAgent")

# ==================== DETECTION MODULES ====================

class AdvancedProcessDetector:
    """Enhanced process detection with behavioral analysis"""
    
    def __init__(self):
        self.suspicious_process_names = [
            'crypto', 'encrypt', 'ransom', 'locker', 'bitcoin',
            'wallet', 'decrypt', 'payment', 'recover', 'tor',
            'miner', 'mining', 'coin', 'bitcoin'
        ]
        self.suspicious_cmd_patterns = [
            r'encrypt', r'crypto', r'ransom', r'\.encrypted',
            r'--encrypt', r'-e', r'--crypto', r'miner'
        ]
        self.process_history = {}
        
    def analyze_process(self, pid):
        """Comprehensive process analysis with threat scoring"""
        try:
            process = psutil.Process(pid)
            process_info = self._get_process_info(process)
            threat_score = self._calculate_threat_score(process_info)
            
            result = {
                "process_info": process_info,
                "threat_score": threat_score,
                "threat_level": self._get_threat_level(threat_score),
                "timestamp": datetime.now().isoformat(),
                "recommended_action": self._get_recommended_action(threat_score)
            }
            
            # Log high threat processes
            if threat_score > 0.5:
                logger.warning(f"🚨 High threat process detected: {process_info['name']} (PID: {pid}, Score: {threat_score})")
            
            return result
            
        except psutil.NoSuchProcess:
            return {"error": "Process not found", "pid": pid}
        except Exception as e:
            logger.error(f"Error analyzing process {pid}: {e}")
            return {"error": str(e), "pid": pid}
    
    def _get_process_info(self, process):
        """Get detailed process information"""
        with process.oneshot():
            try:
                cmdline = process.cmdline()
            except:
                cmdline = []
                
            try:
                open_files = len(process.open_files()) if process.open_files() else 0
            except:
                open_files = 0
                
            try:
                connections = len(process.connections()) if process.connections() else 0
            except:
                connections = 0
        
        return {
            "pid": process.pid,
            "name": process.name(),
            "exe": process.exe() if process.exe() else "Unknown",
            "cmdline": cmdline,
            "cpu_percent": process.cpu_percent(),
            "memory_percent": process.memory_percent(),
            "create_time": datetime.fromtimestamp(process.create_time()).isoformat(),
            "status": process.status(),
            "username": process.username(),
            "num_threads": process.num_threads(),
            "open_files": open_files,
            "connections": connections
        }
    
    def _calculate_threat_score(self, process_info):
        """Calculate comprehensive threat score (0.0 - 1.0)"""
        score = 0.0
        
        # 1. Suspicious process name (40% weight)
        process_name = process_info['name'].lower()
        if any(pattern in process_name for pattern in self.suspicious_process_names):
            score += 0.4
            logger.info(f"⚠️ Suspicious process name: {process_name}")
        
        # 2. Suspicious command line (30% weight)
        cmdline = ' '.join(process_info['cmdline']).lower()
        for pattern in self.suspicious_cmd_patterns:
            if re.search(pattern, cmdline):
                score += 0.3
                logger.info(f"⚠️ Suspicious command line: {cmdline}")
                break
        
        # 3. High resource usage (20% weight)
        if process_info['cpu_percent'] > 80:
            score += 0.2
        if process_info['memory_percent'] > 50:
            score += 0.1
        
        # 4. Many open files - potential encryption (15% weight)
        if process_info['open_files'] > 50:
            score += 0.15
        
        # 5. Young process with high activity (15% weight)
        process_age = (datetime.now() - datetime.fromisoformat(process_info['create_time'])).total_seconds()
        if process_age < 60 and (process_info['open_files'] > 10 or process_info['cpu_percent'] > 50):
            score += 0.15
        
        return min(1.0, round(score, 2))
    
    def _get_threat_level(self, score):
        if score > 0.7:
            return "CRITICAL"
        elif score > 0.5:
            return "HIGH" 
        elif score > 0.3:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _get_recommended_action(self, score):
        if score > 0.7:
            return "IMMEDIATE_TERMINATION"
        elif score > 0.5:
            return "INVESTIGATE_AND_MONITOR"
        elif score > 0.3:
            return "MONITOR_CLOSELY"
        else:
            return "NO_ACTION"
    
    def scan_all_processes(self):
        """Scan all running processes for threats"""
        results = []
        logger.info("🔍 Scanning all running processes...")
        
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                analysis = self.analyze_process(proc.info['pid'])
                if 'error' not in analysis:
                    results.append(analysis)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        # Sort by threat score (highest first)
        results.sort(key=lambda x: x.get('threat_score', 0), reverse=True)
        return results

class RansomwareFileHandler(FileSystemEventHandler):
    """File system event handler for ransomware detection"""
    
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.suspicious_patterns = [
            '.encrypted', '.locked', '.crypto', '.ransom', 
            '.locky', '.cerber', '.cryptolocker', '.cryptowall'
        ]
        self.rapid_changes = {}
        self.alert_count = 0
        
    def on_modified(self, event):
        if not event.is_directory:
            self._analyze_file_event(event.src_path, "MODIFIED")
    
    def on_created(self, event):
        if not event.is_directory:
            self._analyze_file_event(event.src_path, "CREATED")
    
    def on_deleted(self, event):
        if not event.is_directory:
            self._analyze_file_event(event.src_path, "DELETED")
    
    def _analyze_file_event(self, file_path, event_type):
        """Analyze file events for ransomware patterns"""
        try:
            filename = os.path.basename(file_path).lower()
            
            # Check for suspicious file extensions
            for pattern in self.suspicious_patterns:
                if pattern in filename:
                    self.alert_count += 1
                    alert_data = {
                        "type": "SUSPICIOUS_FILE_DETECTED",
                        "file_path": file_path,
                        "event_type": event_type,
                        "pattern": pattern,
                        "threat_level": "HIGH",
                        "alert_count": self.alert_count,
                        "timestamp": datetime.now().isoformat()
                    }
                    
                    logger.warning(f"🚨 SUSPICIOUS FILE: {file_path} (Pattern: {pattern})")
                    self.alert_callback(alert_data)
                    return
            
            # Check for rapid modifications (encryption pattern)
            current_time = time.time()
            if file_path in self.rapid_changes:
                time_diff = current_time - self.rapid_changes[file_path]
                if time_diff < 2.0:  # Multiple changes within 2 seconds
                    self.alert_count += 1
                    alert_data = {
                        "type": "RAPID_FILE_CHANGES",
                        "file_path": file_path,
                        "event_type": event_type,
                        "changes_per_second": round(1/time_diff, 2),
                        "threat_level": "MEDIUM",
                        "alert_count": self.alert_count,
                        "timestamp": datetime.now().isoformat()
                    }
                    
                    logger.warning(f"⚠️ RAPID FILE CHANGES: {file_path} ({1/time_diff:.1f} changes/sec)")
                    self.alert_callback(alert_data)
            
            self.rapid_changes[file_path] = current_time
            
        except Exception as e:
            logger.error(f"Error analyzing file event {file_path}: {e}")

class FileSystemMonitor:
    """Real-time file system monitoring"""
    
    def __init__(self, alert_callback, watch_paths=None):
        self.alert_callback = alert_callback
        self.watch_paths = watch_paths or [
            os.path.expanduser("~/Documents"),
            os.path.expanduser("~/Desktop"), 
            os.path.expanduser("~/Downloads"),
            os.path.expanduser("~/Pictures")
        ]
        self.observer = Observer()
        self.handler = RansomwareFileHandler(alert_callback)
        self.is_running = False
        
    def start(self):
        """Start file system monitoring"""
        for path in self.watch_paths:
            if os.path.exists(path):
                self.observer.schedule(self.handler, path, recursive=True)
                logger.info(f"📁 Monitoring directory: {path}")
            else:
                logger.warning(f"Directory not found, skipping: {path}")
        
        self.observer.start()
        self.is_running = True
        logger.info("✅ File system monitoring STARTED")
    
    def stop(self):
        """Stop file system monitoring"""
        self.observer.stop()
        self.observer.join()
        self.is_running = False
        logger.info("🛑 File system monitoring STOPPED")

# ==================== WEB SOCKET MANAGER ====================

class WebSocketManager:
    """Manage WebSocket connections for real-time alerts"""
    
    def __init__(self):
        self.active_connections: List[WebSocket] = []
    
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info("🔗 WebSocket client connected")
    
    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
        logger.info("🔌 WebSocket client disconnected")
    
    async def broadcast_alert(self, alert_data: Dict):
        """Broadcast alert to all connected clients"""
        message = {
            "type": "SECURITY_ALERT",
            "timestamp": datetime.now().isoformat(),
            "data": alert_data
        }
        
        disconnected_connections = []
        for connection in self.active_connections:
            try:
                await connection.send_text(json.dumps(message))
            except Exception as e:
                logger.error(f"Error sending WebSocket message: {e}")
                disconnected_connections.append(connection)
        
        # Remove disconnected clients
        for connection in disconnected_connections:
            self.active_connections.remove(connection)

# ==================== FASTAPI APPLICATION ====================

# Global components
process_detector = AdvancedProcessDetector()
file_monitor = None
ws_manager = WebSocketManager()

def file_alert_callback(alert_data):
    """Callback for file system alerts"""
    logger.warning(f"🚨 FILE ALERT: {alert_data['file_path']}")
    # Broadcast alert via WebSocket
    asyncio.create_task(ws_manager.broadcast_alert(alert_data))

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan management"""
    # Startup
    global file_monitor
    
    logger.info("🛡️ Initializing Enhanced AI Ransomware Agent...")
    
    # Initialize file system monitoring
    file_monitor = FileSystemMonitor(file_alert_callback)
    file_monitor.start()
    
    logger.info("🎯 Enhanced AI Ransomware Agent STARTED successfully!")
    logger.info("🌐 Server running on: http://localhost:8081")
    logger.info("📚 API Documentation: http://localhost:8081/docs")
    
    yield
    
    # Shutdown
    if file_monitor:
        file_monitor.stop()
    logger.info("🛑 Enhanced AI Ransomware Agent STOPPED")

app = FastAPI(
    title="AI Ransomware Agent - Enhanced Detection",
    description="Real-time ransomware detection with file monitoring and process analysis",
    version="4.0.0",
    lifespan=lifespan
)

# ==================== API ENDPOINTS ====================

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint for real-time alerts"""
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keep connection alive, wait for messages
            data = await websocket.receive_text()
            message = json.loads(data)
            
            # Handle client messages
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
    """Root endpoint with agent information"""
    return {
        "message": "🛡️ ENHANCED AI Ransomware Agent - ACTIVE",
        "status": "operational",
        "version": "4.0.0",
        "port": 8081,
        "features": [
            "Real-time File System Monitoring",
            "Advanced Process Behavior Analysis",
            "WebSocket Real-time Alerts",
            "Multi-layer Threat Detection",
            "Automated Threat Scoring"
        ],
        "endpoints": {
            "detection": "/api/v1/detect/*",
            "prevention": "/api/v1/prevent/*",
            "monitoring": "/api/v1/status",
            "websocket": "/ws"
        }
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "file_monitor": "active" if file_monitor and file_monitor.is_running else "inactive",
            "process_detector": "active",
            "websocket": f"active ({len(ws_manager.active_connections)} connections)"
        }
    }

@app.get("/api/v1/status")
async def system_status():
    """System status and metrics"""
    cpu_percent = psutil.cpu_percent()
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage('/')
    processes = list(psutil.process_iter())
    
    return {
        "agent_id": "Kali-Enhanced-Agent",
        "status": "HEALTHY",
        "threat_level": "LOW",
        "timestamp": datetime.now().isoformat(),
        "system_metrics": {
            "cpu_usage": cpu_percent,
            "memory_usage": memory.percent,
            "disk_usage": disk.percent,
            "active_processes": len(processes)
        },
        "monitoring": {
            "file_monitor": "active",
            "process_detector": "active",
            "websocket_alerts": "enabled"
        }
    }

@app.get("/api/v1/detect/scan-all")
async def scan_all_processes():
    """
    Scan all running processes for ransomware behavior
    Returns detailed analysis of suspicious processes
    """
    logger.info("🔄 Starting comprehensive process scan...")
    
    results = process_detector.scan_all_processes()
    suspicious_processes = [r for r in results if r.get('threat_score', 0) > 0.3]
    
    # Send alerts for high threat processes
    for process in suspicious_processes:
        if process.get('threat_level') in ['HIGH', 'CRITICAL']:
            await ws_manager.broadcast_alert({
                "type": "SUSPICIOUS_PROCESS_DETECTED",
                "process_info": process.get('process_info', {}),
                "threat_level": process.get('threat_level'),
                "threat_score": process.get('threat_score'),
                "recommended_action": process.get('recommended_action')
            })
    
    return {
        "scan_timestamp": datetime.now().isoformat(),
        "total_processes_scanned": len(results),
        "suspicious_processes_found": len(suspicious_processes),
        "suspicious_processes": suspicious_processes,
        "threat_summary": {
            "critical_count": len([r for r in results if r.get('threat_level') == 'CRITICAL']),
            "high_count": len([r for r in results if r.get('threat_level') == 'HIGH']),
            "medium_count": len([r for r in results if r.get('threat_level') == 'MEDIUM']),
            "low_count": len([r for r in results if r.get('threat_level') == 'LOW'])
        }
    }

@app.post("/api/v1/detect/scan-process")
async def scan_specific_process(pid: int):
    """
    Scan a specific process by PID
    """
    logger.info(f"🔍 Scanning process PID: {pid}")
    
    result = process_detector.analyze_process(pid)
    
    # Send alert if high threat
    if result.get('threat_level') in ['HIGH', 'CRITICAL']:
        await ws_manager.broadcast_alert({
            "type": "HIGH_THREAT_PROCESS_SCANNED",
            "process_info": result.get('process_info', {}),
            "threat_level": result.get('threat_level'),
            "threat_score": result.get('threat_score'),
            "recommended_action": result.get('recommended_action')
        })
    
    return result

@app.post("/api/v1/prevent/kill-process")
async def kill_process(pid: int):
    """
    Terminate a suspicious process
    """
    try:
        import signal
        import os
        
        process_name = "Unknown"
        try:
            process = psutil.Process(pid)
            process_name = process.name()
        except:
            pass
        
        os.kill(pid, signal.SIGTERM)
        
        # Log the action
        logger.warning(f"🛑 PROCESS TERMINATED: {process_name} (PID: {pid})")
        
        # Broadcast termination alert
        await ws_manager.broadcast_alert({
            "type": "PROCESS_TERMINATED",
            "pid": pid,
            "process_name": process_name,
            "action": "terminated",
            "timestamp": datetime.now().isoformat()
        })
        
        return {
            "success": True,
            "message": f"Process {process_name} (PID: {pid}) terminated successfully",
            "action": "process_terminated",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        logger.error(f"Failed to terminate process {pid}: {e}")
        return {
            "success": False,
            "error": str(e),
            "pid": pid
        }

@app.get("/api/v1/monitor/file-alerts")
async def get_file_alerts():
    """Get recent file monitoring alerts (mock endpoint)"""
    return {
        "message": "File alerts are sent via WebSocket in real-time",
        "websocket_endpoint": "/ws",
        "monitored_directories": file_monitor.watch_paths if file_monitor else []
    }

async def get_system_status():
    """Internal function to get system status"""
    cpu_percent = psutil.cpu_percent()
    memory = psutil.virtual_memory()
    processes = list(psutil.process_iter())
    
    return {
        "agent_id": "Kali-Enhanced-Agent",
        "status": "HEALTHY",
        "threat_level": "LOW",
        "active_processes": len(processes),
        "resource_usage": {
            "cpu": cpu_percent,
            "memory": memory.percent
        },
        "timestamp": datetime.now().isoformat()
    }

if __name__ == "__main__":
    logger.info("🚀 STARTING ENHANCED AI RANSOMWARE AGENT")
    logger.info("=" * 50)
    logger.info("🌐 Server: http://localhost:8081")
    logger.info("📚 Docs: http://localhost:8081/docs")
    logger.info("🔗 WebSocket: ws://localhost:8081/ws")
    logger.info("=" * 50)
    logger.info("📋 AVAILABLE ENDPOINTS:")
    logger.info("   GET  /api/v1/detect/scan-all    - Scan all processes")
    logger.info("   POST /api/v1/detect/scan-process - Scan specific process")
    logger.info("   POST /api/v1/prevent/kill-process - Terminate process")
    logger.info("   GET  /api/v1/status             - System status")
    logger.info("   WS   /ws                        - Real-time alerts")
    logger.info("=" * 50)
    
    uvicorn.run(app, host="0.0.0.0", port=8081, log_level="info")
