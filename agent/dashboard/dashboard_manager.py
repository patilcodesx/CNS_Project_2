#!/usr/bin/env python3
"""
Dashboard Manager - Real-time monitoring and visualization
"""
import logging
import json
from datetime import datetime
from typing import Dict, List
import asyncio

logger = logging.getLogger("DashboardManager")

class DashboardManager:
    """Manages real-time dashboard data and visualization"""
    
    def __init__(self):
        self.system_metrics = {
            "cpu_usage": 0,
            "memory_usage": 0,
            "disk_usage": 0,
            "active_processes": 0,
            "network_connections": 0
        }
        self.security_alerts = []
        self.threat_timeline = []
        self.dashboard_stats = {
            "total_processes_scanned": 0,
            "threats_detected": 0,
            "processes_blocked": 0,
            "files_monitored": 0,
            "network_alerts": 0
        }
        
        logger.info("📊 Dashboard Manager initialized")
    
    def update_system_metrics(self, metrics: Dict):
        """Update system metrics for dashboard"""
        self.system_metrics.update(metrics)
    
    def add_security_alert(self, alert: Dict):
        """Add security alert to dashboard"""
        alert["dashboard_timestamp"] = datetime.now().isoformat()
        self.security_alerts.append(alert)
        
        # Keep only last 100 alerts
        if len(self.security_alerts) > 100:
            self.security_alerts.pop(0)
        
        # Update threat timeline
        self.threat_timeline.append({
            "timestamp": datetime.now().isoformat(),
            "threat_level": alert.get("threat_level", "LOW"),
            "type": alert.get("type", "UNKNOWN"),
            "description": alert.get("description", "")
        })
        
        # Keep only last 50 timeline entries
        if len(self.threat_timeline) > 50:
            self.threat_timeline.pop(0)
    
    def update_dashboard_stats(self, stats: Dict):
        """Update dashboard statistics"""
        self.dashboard_stats.update(stats)
    
    def get_dashboard_data(self) -> Dict:
        """Get complete dashboard data"""
        return {
            "system_metrics": self.system_metrics,
            "security_alerts": self.security_alerts[-10:],  # Last 10 alerts
            "threat_timeline": self.threat_timeline,
            "dashboard_stats": self.dashboard_stats,
            "timestamp": datetime.now().isoformat()
        }
    
    def get_threat_summary(self) -> Dict:
        """Get threat summary for dashboard"""
        threat_levels = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        
        for alert in self.security_alerts[-50:]:  # Last 50 alerts
            threat_level = alert.get("threat_level", "LOW")
            if threat_level in threat_levels:
                threat_levels[threat_level] += 1
        
        return {
            "threat_levels": threat_levels,
            "total_alerts": len(self.security_alerts),
            "timestamp": datetime.now().isoformat()
        }
