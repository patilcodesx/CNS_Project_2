import json
import psutil
import os
from typing import List, Dict

class ZeroTrustEnforcer:
    def __init__(self, whitelist_path: str = "agent/zero_trust/whitelist.json"):
        self.whitelist_path = whitelist_path
        self.whitelist = self._load_whitelist()
        self.enabled = True
    
    def _load_whitelist(self) -> Dict:
        """Load whitelist from JSON file"""
        try:
            with open(self.whitelist_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            print(f"Error loading whitelist: {e}")
            return {"approved_processes": [], "approved_directories": []}
    
    def is_process_approved(self, process_name: str) -> bool:
        """Check if a process is in the whitelist"""
        if not self.enabled:
            return True
        
        approved_processes = self.whitelist.get("approved_processes", [])
        return any(approved in process_name.lower() for approved in approved_processes)
    
    def is_directory_approved(self, directory_path: str) -> bool:
        """Check if a directory is approved for access"""
        if not self.enabled:
            return True
        
        approved_dirs = self.whitelist.get("approved_directories", [])
        return any(approved in directory_path for approved in approved_dirs)
    
    def validate_process(self, pid: int) -> Dict[str, bool]:
        """Comprehensive process validation"""
        try:
            process = psutil.Process(pid)
            process_name = process.name()
            
            return {
                'whitelisted': self.is_process_approved(process_name),
                'suspicious_name': self._is_suspicious_name(process_name),
                'high_privileges': os.geteuid() == 0 and process.uids().real == 0
            }
        except psutil.NoSuchProcess:
            return {'whitelisted': False, 'suspicious_name': True, 'high_privileges': False}
    
    def _is_suspicious_name(self, process_name: str) -> bool:
        """Check if process name contains suspicious patterns"""
        suspicious_patterns = self.whitelist.get("suspicious_patterns", [])
        return any(pattern in process_name.lower() for pattern in suspicious_patterns)
    
    def add_to_whitelist(self, process_name: str) -> bool:
        """Add a process to the whitelist"""
        try:
            if process_name not in self.whitelist["approved_processes"]:
                self.whitelist["approved_processes"].append(process_name)
                self._save_whitelist()
            return True
        except Exception as e:
            print(f"Error adding to whitelist: {e}")
            return False
    
    def remove_from_whitelist(self, process_name: str) -> bool:
        """Remove a process from the whitelist"""
        try:
            if process_name in self.whitelist["approved_processes"]:
                self.whitelist["approved_processes"].remove(process_name)
                self._save_whitelist()
            return True
        except Exception as e:
            print(f"Error removing from whitelist: {e}")
            return False
    
    def _save_whitelist(self):
        """Save whitelist to file"""
        try:
            with open(self.whitelist_path, 'w') as f:
                json.dump(self.whitelist, f, indent=2)
        except Exception as e:
            print(f"Error saving whitelist: {e}")
    
    def enable(self):
        """Enable zero trust enforcement"""
        self.enabled = True
    
    def disable(self):
        """Disable zero trust enforcement"""
        self.enabled = False
    
    def get_whitelist(self) -> List[str]:
        """Get current whitelist"""
        return self.whitelist.get("approved_processes", [])
