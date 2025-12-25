#!/usr/bin/env python3
"""
Enhanced Ensemble Detection Engine - Combines all detection methods
"""
import logging
from datetime import datetime
from typing import Dict, List

logger = logging.getLogger("EnsembleDetector")

class EnsembleDetector:
    def __init__(self):
        # Import all detection modules
        from agent.detection.process_detector import ProcessDetector
        from agent.detection.network.network_monitor import NetworkMonitor
        
        self.process_detector = ProcessDetector()
        self.network_monitor = NetworkMonitor()
        self.file_monitor = None
        self.detection_history = []
        
    def initialize_file_monitoring(self, alert_callback, watch_paths=None):
        """Initialize file system monitoring"""
        from agent.detection.file_monitor import FileMonitor
        self.file_monitor = FileMonitor(alert_callback, watch_paths)
        return self.file_monitor
    
    def analyze_system(self) -> Dict:
        """Comprehensive system analysis using all detection methods"""
        results = {
            "timestamp": datetime.now().isoformat(),
            "process_analysis": [],
            "network_analysis": [],
            "file_alerts": [],
            "overall_threat_level": "LOW",
            "recommended_actions": [],
            "threat_summary": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0
            }
        }
        
        # 1. Analyze processes
        logger.info("🔍 Analyzing running processes...")
        process_results = self.process_detector.scan_all_processes()
        results["process_analysis"] = process_results
        
        # 2. Analyze network connections
        logger.info("🌐 Analyzing network connections...")
        network_results = self.network_monitor.analyze_connections()
        results["network_analysis"] = network_results
        
        # 3. Get network statistics
        network_stats = self.network_monitor.get_network_statistics()
        results["network_statistics"] = network_stats
        
        # Calculate overall threat level
        threat_scores = []
        
        # Process threats
        for process in process_results:
            score = process.get('threat_score', 0)
            threat_scores.append(score)
            if score > 0.7:
                results["threat_summary"]["critical"] += 1
            elif score > 0.5:
                results["threat_summary"]["high"] += 1
            elif score > 0.3:
                results["threat_summary"]["medium"] += 1
            elif score > 0.1:
                results["threat_summary"]["low"] += 1
        
        # Network threats
        for network_alert in network_results:
            threat_level = network_alert.get('threat_level', 'LOW')
            if threat_level == 'CRITICAL':
                results["threat_summary"]["critical"] += 1
                threat_scores.append(0.9)
            elif threat_level == 'HIGH':
                results["threat_summary"]["high"] += 1
                threat_scores.append(0.7)
            elif threat_level == 'MEDIUM':
                results["threat_summary"]["medium"] += 1
                threat_scores.append(0.5)
        
        # Determine overall threat level
        if threat_scores:
            max_score = max(threat_scores)
            if max_score > 0.8 or results["threat_summary"]["critical"] > 0:
                results["overall_threat_level"] = "CRITICAL"
                results["recommended_actions"].extend([
                    "IMMEDIATE_NETWORK_ISOLATION",
                    "TERMINATE_SUSPICIOUS_PROCESSES",
                    "ACTIVATE_EMERGENCY_BACKUP"
                ])
            elif max_score > 0.6 or results["threat_summary"]["high"] > 0:
                results["overall_threat_level"] = "HIGH"
                results["recommended_actions"].extend([
                    "INVESTIGATE_NETWORK_CONNECTIONS",
                    "MONITOR_SUSPICIOUS_PROCESSES",
                    "ENHANCE_FILE_MONITORING"
                ])
            elif max_score > 0.4 or results["threat_summary"]["medium"] > 0:
                results["overall_threat_level"] = "MEDIUM"
                results["recommended_actions"].extend([
                    "CONTINUOUS_MONITORING",
                    "NETWORK_TRAFFIC_ANALYSIS",
                    "PROCESS_BEHAVIOR_TRACKING"
                ])
        
        # Store in history
        self.detection_history.append(results)
        if len(self.detection_history) > 100:  # Keep last 100 scans
            self.detection_history.pop(0)
        
        logger.info(f"🎯 System analysis complete. Threat level: {results['overall_threat_level']}")
        return results
    
    def analyze_network_only(self) -> Dict:
        """Network-only analysis for focused monitoring"""
        logger.info("🌐 Performing network-only analysis...")
        network_results = self.network_monitor.analyze_connections()
        network_stats = self.network_monitor.get_network_statistics()
        
        return {
            "timestamp": datetime.now().isoformat(),
            "network_analysis": network_results,
            "network_statistics": network_stats,
            "total_alerts": len(network_results)
        }
    
    def get_detection_history(self) -> List[Dict]:
        """Get detection history"""
        return self.detection_history
    
    def get_system_health(self) -> Dict:
        """Get system health status"""
        return {
            "timestamp": datetime.now().isoformat(),
            "components": {
                "process_detector": "active",
                "network_monitor": "active",
                "file_monitor": "active" if self.file_monitor else "inactive",
                "ensemble_engine": "active"
            },
            "last_scan": self.detection_history[-1] if self.detection_history else "No scans yet"
        }
