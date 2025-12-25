#!/usr/bin/env python3
"""
Zero-Trust Policy Manager - Dynamic policy enforcement
"""
import json
import logging
import hashlib
import os
from datetime import datetime
from typing import Dict, List, Set
from pathlib import Path

logger = logging.getLogger("ZeroTrustPolicy")

class ZeroTrustPolicyManager:
    """Zero-Trust policy management and enforcement"""
    
    def __init__(self, policy_file: str = "zero_trust_policies.json"):
        self.policy_file = policy_file
        self.policies = {}
        self.whitelist = set()
        self.violations = []
        self.enforcement_enabled = True
        
        self._load_policies()
        self._load_whitelist()
        logger.info("🔐 Zero-Trust Policy Manager initialized")
    
    def _load_policies(self):
        """Load policies from file or create defaults"""
        default_policies = {
            "process_execution": {
                "enabled": True,
                "whitelist_only": True,
                "block_suspicious_names": True,
                "require_digital_signature": False,
                "max_cpu_percent": 80,
                "max_memory_percent": 70
            },
            "file_access": {
                "enabled": True,
                "protected_directories": [
                    "/home/{user}/Documents",
                    "/home/{user}/Desktop", 
                    "/home/{user}/Downloads",
                    "/etc",
                    "/bin",
                    "/usr/bin"
                ],
                "block_encryption_patterns": True
            },
            "network_access": {
                "enabled": True,
                "block_smb_outbound": True,
                "block_unknown_outbound": False,
                "allowed_ports": [80, 443, 53]
            },
            "behavior_monitoring": {
                "enabled": True,
                "max_file_operations_per_second": 50,
                "max_network_connections": 10,
                "block_rapid_process_creation": True
            }
        }
        
        try:
            if os.path.exists(self.policy_file):
                with open(self.policy_file, 'r') as f:
                    self.policies = json.load(f)
                logger.info(f"✅ Policies loaded from {self.policy_file}")
            else:
                self.policies = default_policies
                self._save_policies()
                logger.info("✅ Default policies created and saved")
        except Exception as e:
            logger.error(f"❌ Failed to load policies: {e}")
            self.policies = default_policies
    
    def _load_whitelist(self):
        """Load process whitelist"""
        whitelist_file = "agent/data/whitelist/approved_processes.json"
        default_whitelist = {
            "approved_processes": [
                "systemd", "bash", "python", "curl", "wget", "ping",
                "ls", "cat", "grep", "find", "ps", "top", "htop",
                "firefox", "chrome", "nautilus", "gedit", "code",
                "ssh", "scp", "rsync"
            ],
            "approved_paths": [
                "/bin/", "/usr/bin/", "/usr/local/bin/",
                "/opt/", "/snap/bin/"
            ]
        }
        
        try:
            os.makedirs(os.path.dirname(whitelist_file), exist_ok=True)
            if os.path.exists(whitelist_file):
                with open(whitelist_file, 'r') as f:
                    whitelist_data = json.load(f)
                    self.whitelist = set(whitelist_data.get("approved_processes", []))
                logger.info(f"✅ Whitelist loaded with {len(self.whitelist)} processes")
            else:
                self.whitelist = set(default_whitelist["approved_processes"])
                with open(whitelist_file, 'w') as f:
                    json.dump(default_whitelist, f, indent=2)
                logger.info("✅ Default whitelist created")
        except Exception as e:
            logger.error(f"❌ Failed to load whitelist: {e}")
            self.whitelist = set(default_whitelist["approved_processes"])
    
    def _save_policies(self):
        """Save policies to file"""
        try:
            with open(self.policy_file, 'w') as f:
                json.dump(self.policies, f, indent=2)
        except Exception as e:
            logger.error(f"❌ Failed to save policies: {e}")
    
    def validate_process_execution(self, process_info: Dict) -> Dict:
        """Validate process against zero-trust policies"""
        validation_result = {
            "allowed": True,
            "violations": [],
            "risk_score": 0.0,
            "timestamp": datetime.now().isoformat()
        }
        
        if not self.enforcement_enabled:
            return validation_result
        
        process_name = process_info.get('name', '').lower()
        process_path = process_info.get('exe', '')
        process_cmdline = ' '.join(process_info.get('cmdline', [])).lower()
        
        # Check whitelist
        if self.policies["process_execution"]["whitelist_only"]:
            if not self._is_whitelisted(process_name, process_path):
                validation_result["allowed"] = False
                validation_result["violations"].append("PROCESS_NOT_WHITELISTED")
                validation_result["risk_score"] += 0.8
                logger.warning(f"🚫 Blocked non-whitelisted process: {process_name}")
        
        # Check suspicious names
        if self.policies["process_execution"]["block_suspicious_names"]:
            suspicious_patterns = ['crypto', 'encrypt', 'ransom', 'locker', 'miner']
            if any(pattern in process_name for pattern in suspicious_patterns):
                validation_result["allowed"] = False
                validation_result["violations"].append("SUSPICIOUS_PROCESS_NAME")
                validation_result["risk_score"] += 0.9
                logger.warning(f"🚫 Blocked suspicious process name: {process_name}")
        
        # Check resource limits
        cpu_percent = process_info.get('cpu_percent', 0)
        memory_percent = process_info.get('memory_percent', 0)
        
        max_cpu = self.policies["process_execution"]["max_cpu_percent"]
        max_memory = self.policies["process_execution"]["max_memory_percent"]
        
        if cpu_percent > max_cpu:
            validation_result["violations"].append("HIGH_CPU_USAGE")
            validation_result["risk_score"] += 0.3
            logger.warning(f"⚠️ High CPU usage detected: {process_name} ({cpu_percent}%)")
        
        if memory_percent > max_memory:
            validation_result["violations"].append("HIGH_MEMORY_USAGE")
            validation_result["risk_score"] += 0.3
            logger.warning(f"⚠️ High memory usage detected: {process_name} ({memory_percent}%)")
        
        # Check command line for suspicious patterns
        suspicious_cmd_patterns = ['encrypt', 'decrypt', 'crypto', '--encrypt', '-e']
        if any(pattern in process_cmdline for pattern in suspicious_cmd_patterns):
            validation_result["violations"].append("SUSPICIOUS_COMMAND_LINE")
            validation_result["risk_score"] += 0.6
            logger.warning(f"⚠️ Suspicious command line: {process_name}")
        
        # Log violation if any
        if validation_result["violations"]:
            self._log_violation(process_info, validation_result)
        
        return validation_result
    
    def _is_whitelisted(self, process_name: str, process_path: str) -> bool:
        """Check if process is whitelisted"""
        # Check process name
        if process_name in self.whitelist:
            return True
        
        # Check process path against approved directories
        approved_paths = [
            "/bin/", "/usr/bin/", "/usr/local/bin/",
            "/opt/", "/snap/bin/", "/usr/sbin/"
        ]
        
        for approved_path in approved_paths:
            if process_path.startswith(approved_path):
                return True
        
        return False
    
    def _log_violation(self, process_info: Dict, validation_result: Dict):
        """Log policy violation"""
        violation = {
            "timestamp": datetime.now().isoformat(),
            "process_name": process_info.get('name'),
            "process_pid": process_info.get('pid'),
            "process_path": process_info.get('exe'),
            "violations": validation_result["violations"],
            "risk_score": validation_result["risk_score"],
            "action_taken": "BLOCKED" if not validation_result["allowed"] else "WARNING"
        }
        
        self.violations.append(violation)
        
        # Keep only last 1000 violations
        if len(self.violations) > 1000:
            self.violations.pop(0)
    
    def add_to_whitelist(self, process_name: str) -> bool:
        """Add process to whitelist"""
        try:
            self.whitelist.add(process_name.lower())
            self._save_whitelist()
            logger.info(f"✅ Added to whitelist: {process_name}")
            return True
        except Exception as e:
            logger.error(f"❌ Failed to add to whitelist: {e}")
            return False
    
    def remove_from_whitelist(self, process_name: str) -> bool:
        """Remove process from whitelist"""
        try:
            if process_name.lower() in self.whitelist:
                self.whitelist.remove(process_name.lower())
                self._save_whitelist()
                logger.info(f"✅ Removed from whitelist: {process_name}")
                return True
            return False
        except Exception as e:
            logger.error(f"❌ Failed to remove from whitelist: {e}")
            return False
    
    def _save_whitelist(self):
        """Save whitelist to file"""
        try:
            whitelist_file = "agent/data/whitelist/approved_processes.json"
            whitelist_data = {
                "approved_processes": list(self.whitelist),
                "approved_paths": [
                    "/bin/", "/usr/bin/", "/usr/local/bin/",
                    "/opt/", "/snap/bin/"
                ]
            }
            with open(whitelist_file, 'w') as f:
                json.dump(whitelist_data, f, indent=2)
        except Exception as e:
            logger.error(f"❌ Failed to save whitelist: {e}")
    
    def get_policy_status(self) -> Dict:
        """Get current policy status"""
        return {
            "enforcement_enabled": self.enforcement_enabled,
            "whitelist_size": len(self.whitelist),
            "total_violations": len(self.violations),
            "policies_loaded": len(self.policies),
            "timestamp": datetime.now().isoformat()
        }
    
    def enable_enforcement(self):
        """Enable zero-trust enforcement"""
        self.enforcement_enabled = True
        logger.info("✅ Zero-Trust enforcement enabled")
    
    def disable_enforcement(self):
        """Disable zero-trust enforcement"""
        self.enforcement_enabled = False
        logger.info("⚠️ Zero-Trust enforcement disabled")
    
    def get_recent_violations(self, limit: int = 50) -> List[Dict]:
        """Get recent policy violations"""
        return self.violations[-limit:] if self.violations else []
    
    def get_whitelist(self) -> List[str]:
        """Get current whitelist"""
        return sorted(list(self.whitelist))
