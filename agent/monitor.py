import asyncio
import psutil
import time
from datetime import datetime
from typing import Dict, List
from agent.detection.ensemble_detector import EnsembleDetector
from agent.prevention.process_control import ProcessController
from agent.prevention.file_lock import FileLockSystem
from agent.prevention.backup import BackupSystem
from agent.zero_trust.zero_trust_enforcer import ZeroTrustEnforcer
from agent.utils.feature_extraction import FeatureExtractor
from agent.api.models import AlertPayload, AgentStatus, ThreatLevel

class RealTimeMonitor:
    def __init__(self, detector: EnsembleDetector, zero_trust: ZeroTrustEnforcer, 
                 backup_system: BackupSystem, websocket_manager):
        self.detector = detector
        self.zero_trust = zero_trust
        self.backup_system = backup_system
        self.process_controller = ProcessController()
        self.file_lock = FileLockSystem()
        self.feature_extractor = FeatureExtractor()
        self.websocket_manager = websocket_manager
        self.running = False
        self.suspicion_threshold = 25
        
        # Monitoring state
        self.process_history = {}
        self.file_access_patterns = {}
        self.network_connections = []
    
    async def start(self):
        """Start the monitoring engine"""
        self.running = True
        print("🛡️ Starting AI Ransomware Monitoring Engine...")
        
        # Start monitoring tasks
        asyncio.create_task(self._monitor_processes())
        asyncio.create_task(self._monitor_network())
        asyncio.create_task(self._monitor_file_system())
        asyncio.create_task(self._system_health_check())
    
    async def stop(self):
        """Stop the monitoring engine"""
        self.running = False
        print("🛑 Stopping Monitoring Engine...")
    
    async def _monitor_processes(self):
        """Monitor system processes for suspicious activity"""
        while self.running:
            try:
                for process in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent', 'create_time']):
                    try:
                        process_info = process.info
                        features = self.feature_extractor.extract_process_features(process_info)
                        
                        # Run detection
                        detection_result = self.detector.detect(features, process_info)
                        
                        # Check if action is needed
                        if (detection_result.threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL] or 
                            detection_result.suspicion_score > self.suspicion_threshold):
                            
                            await self._handle_threat_detection(detection_result, process_info)
                            
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                
                await asyncio.sleep(2)  # Check every 2 seconds
                
            except Exception as e:
                print(f"Error in process monitoring: {e}")
                await asyncio.sleep(5)
    
    async def _monitor_network(self):
        """Monitor network connections"""
        while self.running:
            try:
                connections = []
                for conn in psutil.net_connections(kind='inet'):
                    if conn.status == 'ESTABLISHED':
                        connections.append({
                            'laddr': conn.laddr,
                            'raddr': conn.raddr,
                            'status': conn.status,
                            'pid': conn.pid
                        })
                
                self.network_connections = connections
                
                # Check for suspicious network patterns
                suspicious_ports = [445, 139, 135]  # SMB ports often used in ransomware
                for conn in connections:
                    if conn['laddr'] and conn['laddr'].port in suspicious_ports:
                        print(f"⚠️ Suspicious network connection on port {conn['laddr'].port}")
                
                await asyncio.sleep(10)  # Check every 10 seconds
                
            except Exception as e:
                print(f"Error in network monitoring: {e}")
                await asyncio.sleep(10)
    
    async def _monitor_file_system(self):
        """Monitor file system for encryption patterns"""
        while self.running:
            try:
                # Monitor for rapid file changes (simplified)
                # In production, this would use watchdog or similar
                await asyncio.sleep(5)
                
            except Exception as e:
                print(f"Error in file system monitoring: {e}")
                await asyncio.sleep(5)
    
    async def _system_health_check(self):
        """Perform system health checks"""
        while self.running:
            try:
                cpu_percent = psutil.cpu_percent(interval=1)
                memory = psutil.virtual_memory()
                disk = psutil.disk_usage('/')
                
                if cpu_percent > 90:
                    print(f"🚨 High CPU usage: {cpu_percent}%")
                if memory.percent > 90:
                    print(f"🚨 High memory usage: {memory.percent}%")
                
                await asyncio.sleep(30)  # Check every 30 seconds
                
            except Exception as e:
                print(f"Error in health check: {e}")
                await asyncio.sleep(30)
    
    async def _handle_threat_detection(self, detection_result, process_info):
        """Handle detected threats"""
        print(f"🚨 THREAT DETECTED: {process_info['name']} (PID: {process_info['pid']})")
        print(f"   Threat Level: {detection_result.threat_level}")
        print(f"   Confidence: {detection_result.confidence:.2f}")
        print(f"   Suspicion Score: {detection_result.suspicion_score:.1f}")
        
        # Immediate local actions
        actions_taken = []
        
        # Kill suspicious process
        if self.process_controller.kill_process(process_info['pid'], process_info['name']):
            actions_taken.append("process_killed")
            print(f"   ✅ Process terminated: {process_info['name']}")
        
        # Lock critical directories
        critical_dirs = ["/home/kali/Documents", "/home/kali/Desktop"]
        for directory in critical_dirs:
            if self.file_lock.lock_directory(directory):
                actions_taken.append(f"directory_locked:{directory}")
        
        # Create emergency backup
        backup_path = self.backup_system.emergency_backup(critical_dirs)
        if backup_path:
            actions_taken.append("emergency_backup_created")
            print(f"   ✅ Emergency backup created: {backup_path}")
        
        # Send alert to central hub
        alert = AlertPayload(
            agent_id="PC-A",  # Would come from config
            status=AgentStatus.INFECTED_CONTAINED,
            threat_level=detection_result.threat_level,
            malware_process=process_info['name'],
            detection_confidence=detection_result.confidence,
            suspicion_score=detection_result.suspicion_score,
            actions_taken=actions_taken,
            forensic_data=detection_result.evidence
        )
        
        # Send to central hub via WebSocket
        if self.websocket_manager:
            await self.websocket_manager.send_alert(alert)
    
    def is_running(self) -> bool:
        """Check if monitor is running"""
        return self.running
