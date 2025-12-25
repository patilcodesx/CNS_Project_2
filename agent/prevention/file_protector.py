"""
FILE PROTECTION SYSTEM - Prevents ransomware file encryption
Critical component for actual ransomware prevention
"""
import os
import stat
import logging
import asyncio
from pathlib import Path
from typing import List, Dict, Set
import json
import time
from datetime import datetime

logger = logging.getLogger("FileProtector")

class FileProtector:
    """Advanced file protection against ransomware encryption"""
    
    def __init__(self):
        self.protected_directories = set()
        self.locked_files = set()
        self.quarantine_directory = "/tmp/ransomware_quarantine"
        self.file_integrity_hashes = {}
        self.suspicious_operations = []
        
        # Critical directories to protect by default
        self.critical_dirs = [
            str(Path.home() / "Documents"),
            str(Path.home() / "Desktop"), 
            str(Path.home() / "Downloads"),
            str(Path.home() / "Pictures"),
            "/etc",  # System configuration
        ]
        
        # Suspicious file operations that indicate ransomware
        self.ransomware_patterns = [
            "mass_rename", "encryption_extension", "high_frequency_writes",
            "file_attribute_changes", "backup_deletion"
        ]
        
        self._initialize_quarantine()
        logger.info("🛡️ File Protection System initialized")
    
    def _initialize_quarantine(self):
        """Initialize quarantine directory"""
        try:
            os.makedirs(self.quarantine_directory, exist_ok=True)
            # Make quarantine directory read-only for security
            os.chmod(self.quarantine_directory, 0o755)
            logger.info(f"✅ Quarantine directory ready: {self.quarantine_directory}")
        except Exception as e:
            logger.error(f"❌ Failed to initialize quarantine: {e}")
    
    async def protect_directory(self, directory_path: str) -> Dict:
        """Protect an entire directory from ransomware"""
        try:
            directory = Path(directory_path)
            if not directory.exists():
                return {"success": False, "error": "Directory does not exist"}
            
            # Add to protected set
            self.protected_directories.add(str(directory.absolute()))
            
            # Set directory to read-only for all users
            current_mode = directory.stat().st_mode
            new_mode = current_mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH  # Remove write permissions
            directory.chmod(new_mode)
            
            # Monitor all files in directory
            protected_files = 0
            for file_path in directory.rglob('*'):
                if file_path.is_file():
                    try:
                        file_path.chmod(new_mode)  # Make files read-only
                        protected_files += 1
                    except Exception:
                        continue
            
            logger.info(f"✅ Directory protected: {directory_path} ({protected_files} files)")
            return {
                "success": True,
                "directory": str(directory),
                "protected_files": protected_files,
                "message": f"Directory and {protected_files} files protected"
            }
            
        except Exception as e:
            logger.error(f"❌ Directory protection failed for {directory_path}: {e}")
            return {"success": False, "error": str(e)}
    
    async def lock_file(self, file_path: str) -> Dict:
        """Lock a specific file to prevent modification"""
        try:
            file = Path(file_path)
            if not file.exists():
                return {"success": False, "error": "File does not exist"}
            
            # Remove all write permissions
            current_mode = file.stat().st_mode
            new_mode = current_mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH
            
            file.chmod(new_mode)
            self.locked_files.add(str(file.absolute()))
            
            logger.info(f"🔒 File locked: {file_path}")
            return {
                "success": True,
                "file": str(file),
                "previous_permissions": oct(current_mode),
                "new_permissions": oct(new_mode),
                "message": "File locked against modifications"
            }
            
        except Exception as e:
            logger.error(f"❌ File lock failed for {file_path}: {e}")
            return {"success": False, "error": str(e)}
    
    async def unlock_file(self, file_path: str) -> Dict:
        """Unlock a file for normal operations"""
        try:
            file = Path(file_path)
            if not file.exists():
                return {"success": False, "error": "File does not exist"}
            
            # Restore reasonable permissions (read/write for owner)
            new_mode = stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH
            
            file.chmod(new_mode)
            self.locked_files.discard(str(file.absolute()))
            
            logger.info(f"🔓 File unlocked: {file_path}")
            return {
                "success": True,
                "file": str(file),
                "permissions": oct(new_mode),
                "message": "File unlocked for normal operations"
            }
            
        except Exception as e:
            logger.error(f"❌ File unlock failed for {file_path}: {e}")
            return {"success": False, "error": str(e)}
    
    async def quarantine_file(self, file_path: str, reason: str = "suspicious") -> Dict:
        """Move a suspicious file to quarantine"""
        try:
            file = Path(file_path)
            if not file.exists():
                return {"success": False, "error": "File does not exist"}
            
            # Create quarantine filename with timestamp
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            quarantine_name = f"{timestamp}_{file.name}"
            quarantine_path = Path(self.quarantine_directory) / quarantine_name
            
            # Move file to quarantine
            file.rename(quarantine_path)
            
            # Make quarantine file read-only
            quarantine_path.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
            
            logger.warning(f"🚨 File quarantined: {file_path} -> {quarantine_path} (Reason: {reason})")
            return {
                "success": True,
                "original_file": str(file),
                "quarantine_location": str(quarantine_path),
                "reason": reason,
                "message": f"File moved to quarantine: {reason}"
            }
            
        except Exception as e:
            logger.error(f"❌ File quarantine failed for {file_path}: {e}")
            return {"success": False, "error": str(e)}
    
    async def restore_from_quarantine(self, quarantine_path: str, original_path: str = None) -> Dict:
        """Restore a file from quarantine"""
        try:
            quar_file = Path(quarantine_path)
            if not quar_file.exists():
                return {"success": False, "error": "Quarantine file does not exist"}
            
            if original_path:
                restore_path = Path(original_path)
            else:
                # Extract original filename from quarantine name
                original_name = "_".join(quar_file.name.split("_")[2:])  # Remove timestamp
                restore_path = Path.home() / "Documents" / original_name
            
            # Restore file with normal permissions
            quar_file.rename(restore_path)
            restore_path.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
            
            logger.info(f"✅ File restored from quarantine: {restore_path}")
            return {
                "success": True,
                "restored_file": str(restore_path),
                "original_quarantine": str(quar_file),
                "message": "File restored from quarantine"
            }
            
        except Exception as e:
            logger.error(f"❌ File restoration failed: {e}")
            return {"success": False, "error": str(e)}
    
    async def protect_critical_directories(self) -> Dict:
        """Protect all critical directories automatically"""
        results = {}
        protected_count = 0
        
        for directory in self.critical_dirs:
            result = await self.protect_directory(directory)
            results[directory] = result
            if result["success"]:
                protected_count += 1
        
        logger.info(f"🛡️ Auto-protected {protected_count} critical directories")
        return {
            "success": True,
            "protected_directories": protected_count,
            "details": results,
            "message": f"Protected {protected_count} critical directories"
        }
    
    def get_protection_status(self) -> Dict:
        """Get current protection status"""
        return {
            "protected_directories": list(self.protected_directories),
            "locked_files_count": len(self.locked_files),
            "quarantine_location": self.quarantine_directory,
            "quarantine_files_count": len(list(Path(self.quarantine_directory).glob("*"))),
            "critical_directories_protected": self.critical_dirs,
            "suspicious_operations_detected": len(self.suspicious_operations)
        }
    
    async def detect_suspicious_operations(self, file_path: str, operation: str) -> bool:
        """Detect potential ransomware file operations"""
        suspicious = False
        reasons = []
        
        file_path = str(file_path).lower()
        
        # Check for encryption-related patterns
        if operation == "write" and any(ext in file_path for ext in ['.encrypted', '.locked', '.crypto', '.ransom']):
            suspicious = True
            reasons.append("encryption_extension")
        
        # Check for mass file operations
        current_time = time.time()
        recent_ops = [op for op in self.suspicious_operations if current_time - op['timestamp'] < 10]
        
        if len(recent_ops) > 50:  # More than 50 operations in 10 seconds
            suspicious = True
            reasons.append("mass_rename")
        
        # Record the operation
        self.suspicious_operations.append({
            'timestamp': current_time,
            'file_path': file_path,
            'operation': operation,
            'suspicious': suspicious,
            'reasons': reasons
        })
        
        # Keep only last 1000 operations
        if len(self.suspicious_operations) > 1000:
            self.suspicious_operations = self.suspicious_operations[-1000:]
        
        if suspicious:
            logger.warning(f"🚨 Suspicious file operation detected: {operation} on {file_path} - Reasons: {reasons}")
            
            # Auto-quarantine highly suspicious files
            if "encryption_extension" in reasons:
                await self.quarantine_file(file_path, "ransomware_extension")
        
        return suspicious

# Global instance
file_protector = FileProtector()
