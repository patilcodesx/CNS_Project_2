#!/usr/bin/env python3
"""
Network Monitoring Module - Detects SMB attacks and lateral movement
"""
import psutil
import socket
import re
import asyncio
from datetime import datetime, timedelta
from typing import Dict, List, Set
import logging
import json

logger = logging.getLogger("NetworkMonitor")

class NetworkMonitor:
    """Real-time network traffic analysis for ransomware detection"""
    
    def __init__(self):
        # Suspicious ports commonly used by ransomware
        self.suspicious_ports = {
            445: "SMB",           # SMB file sharing (common for lateral movement)
            139: "NetBIOS",       # NetBIOS session service
            135: "RPC",           # RPC endpoint mapper
            3389: "RDP",          # Remote Desktop
            22: "SSH",            # SSH
            21: "FTP",            # FTP
            23: "Telnet",         # Telnet
            5985: "WinRM",        # Windows Remote Management
            5986: "WinRM_SSL"     # Windows Remote Management SSL
        }
        
        # Known ransomware C&C patterns
        self.suspicious_domains = [
            "tor2web", "onion", "bitcoin", "blockchain",
            "cryptolocker", "locky", "cerber", "wannacry",
            "petya", "notpetya", "badrabbit"
        ]
        
        # Track connection history for anomaly detection
        self.connection_history = {}
        self.port_scan_threshold = 10  # Ports scanned per minute
        self.data_exfiltration_threshold = 100 * 1024 * 1024  # 100MB
        
        # SMB-specific detection
        self.smb_connections = set()
        self.lateral_movement_attempts = []
        
        logger.info("🌐 Network Monitor initialized")
    
    def analyze_connections(self) -> List[Dict]:
        """Analyze all network connections for suspicious activity"""
        suspicious_connections = []
        
        try:
            # Get all network connections
            connections = psutil.net_connections(kind='inet')
            
            for conn in connections:
                analysis = self._analyze_connection(conn)
                if analysis and analysis.get('threat_level') in ['MEDIUM', 'HIGH', 'CRITICAL']:
                    suspicious_connections.append(analysis)
            
            # Check for port scanning patterns
            port_scan_alerts = self._detect_port_scanning(connections)
            suspicious_connections.extend(port_scan_alerts)
            
            # Check for data exfiltration
            exfiltration_alerts = self._detect_data_exfiltration()
            suspicious_connections.extend(exfiltration_alerts)
            
            # Check for lateral movement
            lateral_movement_alerts = self._detect_lateral_movement(connections)
            suspicious_connections.extend(lateral_movement_alerts)
            
        except Exception as e:
            logger.error(f"Error analyzing network connections: {e}")
        
        return suspicious_connections
    
    def _analyze_connection(self, conn) -> Dict:
        """Analyze individual network connection"""
        try:
            threat_score = 0.0
            alerts = []
            
            # Check for suspicious ports
            if conn.laddr.port in self.suspicious_ports:
                port_info = self.suspicious_ports[conn.laddr.port]
                threat_score += 0.3
                alerts.append(f"Suspicious port: {conn.laddr.port} ({port_info})")
            
            if conn.raddr and conn.raddr.port in self.suspicious_ports:
                port_info = self.suspicious_ports[conn.raddr.port]
                threat_score += 0.4
                alerts.append(f"Remote suspicious port: {conn.raddr.port} ({port_info})")
            
            # High priority: SMB connections (common for lateral movement)
            if conn.laddr.port == 445 or (conn.raddr and conn.raddr.port == 445):
                threat_score += 0.6
                alerts.append("SMB connection detected - potential lateral movement")
                self.smb_connections.add(f"{conn.laddr.ip}:{conn.laddr.port}")
            
            # RDP connections (common for lateral movement)
            if conn.laddr.port == 3389 or (conn.raddr and conn.raddr.port == 3389):
                threat_score += 0.5
                alerts.append("RDP connection detected")
            
            # Check for established connections to suspicious ports
            if conn.status == 'ESTABLISHED' and threat_score > 0:
                threat_score += 0.2
            
            # Get process information if available
            process_info = {}
            if conn.pid:
                try:
                    process = psutil.Process(conn.pid)
                    process_info = {
                        "pid": conn.pid,
                        "name": process.name(),
                        "exe": process.exe(),
                        "cmdline": process.cmdline()
                    }
                    
                    # Check for suspicious process names with network activity
                    suspicious_processes = ['cmd', 'powershell', 'wscript', 'cscript', 'mshta']
                    if any(sp in process.name().lower() for sp in suspicious_processes):
                        threat_score += 0.3
                        alerts.append(f"Suspicious process with network activity: {process.name()}")
                        
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    process_info = {"pid": conn.pid, "error": "Process not accessible"}
            
            # Determine threat level
            threat_level = self._get_threat_level(threat_score)
            
            if threat_level != "LOW":
                connection_info = {
                    "local_address": f"{conn.laddr.ip}:{conn.laddr.port}",
                    "remote_address": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A",
                    "status": conn.status,
                    "family": "IPv4" if conn.family == socket.AF_INET else "IPv6",
                    "type": "TCP" if conn.type == socket.SOCK_STREAM else "UDP",
                    "process_info": process_info,
                    "threat_score": round(threat_score, 2),
                    "threat_level": threat_level,
                    "alerts": alerts,
                    "timestamp": datetime.now().isoformat()
                }
                
                if threat_level in ['HIGH', 'CRITICAL']:
                    logger.warning(f"🚨 Suspicious network connection: {connection_info}")
                
                return connection_info
        
        except Exception as e:
            logger.error(f"Error analyzing connection: {e}")
        
        return None
    
    def _detect_port_scanning(self, connections: List) -> List[Dict]:
        """Detect port scanning patterns"""
        alerts = []
        current_time = datetime.now()
        
        # Group connections by remote IP
        ip_connections = {}
        for conn in connections:
            if conn.raddr:
                remote_ip = conn.raddr.ip
                if remote_ip not in ip_connections:
                    ip_connections[remote_ip] = []
                ip_connections[remote_ip].append(conn)
        
        # Check for port scanning patterns
        for ip, conns in ip_connections.items():
            unique_ports = len(set(conn.raddr.port for conn in conns if conn.raddr))
            
            if unique_ports > self.port_scan_threshold:
                alert = {
                    "type": "PORT_SCANNING_DETECTED",
                    "remote_ip": ip,
                    "ports_scanned": unique_ports,
                    "threshold": self.port_scan_threshold,
                    "threat_level": "HIGH",
                    "timestamp": current_time.isoformat(),
                    "description": f"Potential port scanning from {ip} - {unique_ports} ports contacted"
                }
                alerts.append(alert)
                logger.warning(f"🚨 Port scanning detected from {ip}: {unique_ports} ports")
        
        return alerts
    
    def _detect_data_exfiltration(self) -> List[Dict]:
        """Detect potential data exfiltration patterns"""
        alerts = []
        
        try:
            # Get network I/O statistics
            net_io = psutil.net_io_counters()
            
            # Simple heuristic: large amounts of data sent
            bytes_sent = net_io.bytes_sent
            current_time = datetime.now()
            
            # Check if we have previous data for comparison
            if hasattr(self, 'last_net_io'):
                time_diff = (current_time - self.last_check_time).total_seconds()
                if time_diff > 0:
                    bytes_per_second = (bytes_sent - self.last_net_io.bytes_sent) / time_diff
                    
                    # Alert on high data transmission rates (potential exfiltration)
                    if bytes_per_second > (10 * 1024 * 1024):  # 10 MB/s
                        alert = {
                            "type": "HIGH_DATA_TRANSFER",
                            "bytes_per_second": bytes_per_second,
                            "threat_level": "MEDIUM",
                            "timestamp": current_time.isoformat(),
                            "description": f"High data transfer rate: {bytes_per_second/1024/1024:.2f} MB/s"
                        }
                        alerts.append(alert)
                        logger.warning(f"⚠️ High data transfer detected: {bytes_per_second/1024/1024:.2f} MB/s")
            
            # Update last values
            self.last_net_io = net_io
            self.last_check_time = current_time
            
        except Exception as e:
            logger.error(f"Error detecting data exfiltration: {e}")
        
        return alerts
    
    def _detect_lateral_movement(self, connections: List) -> List[Dict]:
        """Detect lateral movement attempts"""
        alerts = []
        current_time = datetime.now()
        
        # Look for SMB connections to multiple hosts (common in lateral movement)
        smb_targets = set()
        for conn in connections:
            if conn.raddr and (conn.laddr.port == 445 or conn.raddr.port == 445):
                smb_targets.add(conn.raddr.ip)
        
        if len(smb_targets) > 3:  # SMB connections to more than 3 different hosts
            alert = {
                "type": "LATERAL_MOVEMENT_SUSPECTED",
                "smb_targets": list(smb_targets),
                "threat_level": "HIGH",
                "timestamp": current_time.isoformat(),
                "description": f"Potential lateral movement - SMB connections to {len(smb_targets)} different hosts"
            }
            alerts.append(alert)
            logger.warning(f"🚨 Potential lateral movement detected: {len(smb_targets)} SMB targets")
        
        return alerts
    
    def _get_threat_level(self, score: float) -> str:
        """Convert threat score to threat level"""
        if score > 0.8:
            return "CRITICAL"
        elif score > 0.6:
            return "HIGH"
        elif score > 0.4:
            return "MEDIUM"
        elif score > 0.2:
            return "LOW"
        else:
            return "LOW"
    
    def get_network_statistics(self) -> Dict:
        """Get comprehensive network statistics"""
        try:
            connections = psutil.net_connections()
            net_io = psutil.net_io_counters()
            
            # Count connections by type
            established = len([c for c in connections if c.status == 'ESTABLISHED'])
            listening = len([c for c in connections if c.status == 'LISTEN'])
            
            # Count suspicious port usage
            suspicious_ports_count = 0
            for conn in connections:
                if conn.laddr.port in self.suspicious_ports:
                    suspicious_ports_count += 1
            
            return {
                "total_connections": len(connections),
                "established_connections": established,
                "listening_ports": listening,
                "suspicious_port_connections": suspicious_ports_count,
                "bytes_sent": net_io.bytes_sent,
                "bytes_received": net_io.bytes_recv,
                "packets_sent": net_io.packets_sent,
                "packets_received": net_io.packets_recv,
                "smb_connections_count": len(self.smb_connections),
                "timestamp": datetime.now().isoformat()
            }
        except Exception as e:
            logger.error(f"Error getting network statistics: {e}")
            return {"error": str(e)}
    
    def get_monitor_status(self) -> Dict:
        """Get network monitor status"""
        return {
            "status": "active",
            "suspicious_ports_monitored": len(self.suspicious_ports),
            "connection_history_size": len(self.connection_history),
            "smb_connections_detected": len(self.smb_connections),
            "lateral_movement_attempts": len(self.lateral_movement_attempts),
            "timestamp": datetime.now().isoformat()
        }
