#!/usr/bin/env python3
"""
Network Isolation Module - Automated network containment
"""
import os
import subprocess
import logging
from datetime import datetime
from typing import List, Dict

logger = logging.getLogger("NetworkIsolation")

class NetworkIsolation:
    """Network containment and isolation capabilities"""
    
    def __init__(self):
        self.isolation_active = False
        self.blocked_ips = set()
        self.blocked_ports = set()
        
        logger.info("🛡️ Network Isolation system initialized")
    
    def isolate_network(self) -> Dict:
        """Isolate the system from network - emergency containment"""
        try:
            result = {
                "action": "network_isolation",
                "timestamp": datetime.now().isoformat(),
                "steps": [],
                "success": True
            }
            
            # Block all outgoing traffic (emergency containment)
            commands = [
                # Block all outgoing traffic
                "iptables -A OUTPUT -j DROP",
                # Allow local traffic
                "iptables -A OUTPUT -d 127.0.0.1 -j ACCEPT",
                "iptables -A OUTPUT -d 192.168.0.0/16 -j ACCEPT",
                "iptables -A OUTPUT -d 10.0.0.0/8 -j ACCEPT",
                "iptables -A OUTPUT -d 172.16.0.0/12 -j ACCEPT",
                # Block incoming traffic
                "iptables -A INPUT -j DROP",
                "iptables -A INPUT -s 127.0.0.1 -j ACCEPT",
                "iptables -A INPUT -s 192.168.0.0/16 -j ACCEPT",
                "iptables -A INPUT -s 10.0.0.0/8 -j ACCEPT",
                "iptables -A INPUT -s 172.16.0.0/12 -j ACCEPT"
            ]
            
            for cmd in commands:
                try:
                    subprocess.run(cmd.split(), capture_output=True, text=True, timeout=5)
                    result["steps"].append(f"Executed: {cmd}")
                except subprocess.TimeoutExpired:
                    result["steps"].append(f"Timeout: {cmd}")
                    result["success"] = False
                except Exception as e:
                    result["steps"].append(f"Failed: {cmd} - {str(e)}")
                    result["success"] = False
            
            self.isolation_active = True
            result["isolation_status"] = "ACTIVE"
            
            logger.warning("🛑 NETWORK ISOLATION ACTIVATED - System isolated from external networks")
            
            return result
            
        except Exception as e:
            logger.error(f"Failed to isolate network: {e}")
            return {
                "action": "network_isolation",
                "success": False,
                "error": str(e),
                "timestamp": datetime.now().isoformat()
            }
    
    def block_smb_traffic(self) -> Dict:
        """Block SMB traffic specifically (common ransomware propagation)"""
        try:
            result = {
                "action": "block_smb_traffic",
                "timestamp": datetime.now().isoformat(),
                "steps": [],
                "success": True
            }
            
            # Block SMB ports
            smb_ports = [445, 139, 135]
            for port in smb_ports:
                try:
                    # Block incoming SMB
                    cmd = f"iptables -A INPUT -p tcp --dport {port} -j DROP"
                    subprocess.run(cmd.split(), capture_output=True, text=True, timeout=5)
                    result["steps"].append(f"Blocked incoming SMB port: {port}")
                    
                    # Block outgoing SMB
                    cmd = f"iptables -A OUTPUT -p tcp --dport {port} -j DROP"
                    subprocess.run(cmd.split(), capture_output=True, text=True, timeout=5)
                    result["steps"].append(f"Blocked outgoing SMB port: {port}")
                    
                    self.blocked_ports.add(port)
                    
                except Exception as e:
                    result["steps"].append(f"Failed to block SMB port {port}: {str(e)}")
                    result["success"] = False
            
            logger.warning("🚫 SMB traffic blocked - Preventing lateral movement")
            
            return result
            
        except Exception as e:
            logger.error(f"Failed to block SMB traffic: {e}")
            return {
                "action": "block_smb_traffic",
                "success": False,
                "error": str(e)
            }
    
    def block_ip(self, ip_address: str) -> Dict:
        """Block specific IP address"""
        try:
            # Block incoming from IP
            cmd = f"iptables -A INPUT -s {ip_address} -j DROP"
            subprocess.run(cmd.split(), capture_output=True, text=True, timeout=5)
            
            # Block outgoing to IP
            cmd = f"iptables -A OUTPUT -d {ip_address} -j DROP"
            subprocess.run(cmd.split(), capture_output=True, text=True, timeout=5)
            
            self.blocked_ips.add(ip_address)
            
            logger.warning(f"🚫 IP address blocked: {ip_address}")
            
            return {
                "action": "block_ip",
                "ip_address": ip_address,
                "success": True,
                "timestamp": datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to block IP {ip_address}: {e}")
            return {
                "action": "block_ip",
                "ip_address": ip_address,
                "success": False,
                "error": str(e)
            }
    
    def block_port(self, port: int, protocol: str = "tcp") -> Dict:
        """Block specific port"""
        try:
            # Block incoming on port
            cmd = f"iptables -A INPUT -p {protocol} --dport {port} -j DROP"
            subprocess.run(cmd.split(), capture_output=True, text=True, timeout=5)
            
            # Block outgoing on port
            cmd = f"iptables -A OUTPUT -p {protocol} --dport {port} -j DROP"
            subprocess.run(cmd.split(), capture_output=True, text=True, timeout=5)
            
            self.blocked_ports.add(port)
            
            logger.warning(f"🚫 Port blocked: {port}/{protocol}")
            
            return {
                "action": "block_port",
                "port": port,
                "protocol": protocol,
                "success": True,
                "timestamp": datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to block port {port}: {e}")
            return {
                "action": "block_port",
                "port": port,
                "success": False,
                "error": str(e)
            }
    
    def restore_network(self) -> Dict:
        """Restore normal network connectivity"""
        try:
            # Flush iptables rules
            cmd = "iptables -F"
            subprocess.run(cmd.split(), capture_output=True, text=True, timeout=10)
            
            self.isolation_active = False
            self.blocked_ips.clear()
            self.blocked_ports.clear()
            
            logger.info("✅ Network connectivity restored")
            
            return {
                "action": "restore_network",
                "success": True,
                "timestamp": datetime.now().isoformat(),
                "message": "Network connectivity restored"
            }
            
        except Exception as e:
            logger.error(f"Failed to restore network: {e}")
            return {
                "action": "restore_network",
                "success": False,
                "error": str(e)
            }
    
    def get_isolation_status(self) -> Dict:
        """Get current network isolation status"""
        return {
            "isolation_active": self.isolation_active,
            "blocked_ips": list(self.blocked_ips),
            "blocked_ports": list(self.blocked_ports),
            "timestamp": datetime.now().isoformat()
        }
