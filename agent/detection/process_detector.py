#!/usr/bin/env python3
"""
Enhanced Process Detector - Behavioral analysis
"""
import psutil
import re
from datetime import datetime
import logging

logger = logging.getLogger("ProcessDetector")

class ProcessDetector:
    def __init__(self):
        self.suspicious_process_names = [
            'crypto', 'encrypt', 'ransom', 'locker', 'bitcoin',
            'wallet', 'decrypt', 'payment', 'recover', 'tor'
        ]
        self.suspicious_cmd_patterns = [
            r'encrypt', r'crypto', r'ransom', r'\.encrypted',
            r'--encrypt', r'-e', r'--crypto'
        ]
        
    def analyze_process(self, pid):
        """Comprehensive process analysis"""
        try:
            process = psutil.Process(pid)
            process_info = self._get_process_info(process)
            threat_score = self._calculate_threat_score(process_info)
            
            return {
                "process_info": process_info,
                "threat_score": threat_score,
                "threat_level": self._get_threat_level(threat_score),
                "timestamp": datetime.now().isoformat()
            }
            
        except psutil.NoSuchProcess:
            return {"error": "Process not found"}
        except Exception as e:
            logger.error(f"Error analyzing process {pid}: {e}")
            return {"error": str(e)}
    
    def _get_process_info(self, process):
        """Get detailed process information"""
        with process.oneshot():
            return {
                "pid": process.pid,
                "name": process.name(),
                "exe": process.exe(),
                "cmdline": process.cmdline(),
                "cpu_percent": process.cpu_percent(),
                "memory_percent": process.memory_percent(),
                "create_time": datetime.fromtimestamp(process.create_time()),
                "status": process.status(),
                "username": process.username(),
                "num_threads": process.num_threads(),
                "open_files": len(process.open_files()) if process.open_files() else 0,
                "connections": len(process.connections()) if process.connections() else 0
            }
    
    def _calculate_threat_score(self, process_info):
        """Calculate threat score based on multiple factors"""
        score = 0.0
        
        # Suspicious process name
        process_name = process_info['name'].lower()
        if any(pattern in process_name for pattern in self.suspicious_process_names):
            score += 0.4
        
        # Suspicious command line arguments
        cmdline = ' '.join(process_info['cmdline']).lower()
        for pattern in self.suspicious_cmd_patterns:
            if re.search(pattern, cmdline):
                score += 0.3
                break
        
        # High resource usage
        if process_info['cpu_percent'] > 80:
            score += 0.2
        if process_info['memory_percent'] > 50:
            score += 0.1
        
        # Many open files (potential encryption)
        if process_info['open_files'] > 50:
            score += 0.2
        
        # Young process with high activity
        process_age = (datetime.now() - process_info['create_time']).total_seconds()
        if process_age < 60 and (process_info['open_files'] > 10 or process_info['cpu_percent'] > 50):
            score += 0.3
        
        return min(1.0, score)
    
    def _get_threat_level(self, score):
        if score > 0.7:
            return "CRITICAL"
        elif score > 0.5:
            return "HIGH" 
        elif score > 0.3:
            return "MEDIUM"
        else:
            return "LOW"
    
    def scan_all_processes(self):
        """Scan all running processes"""
        results = []
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                analysis = self.analyze_process(proc.info['pid'])
                if analysis.get('threat_score', 0) > 0.3:  # Only return suspicious processes
                    results.append(analysis)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return results
