"""
BACKUP & RECOVERY SYSTEM - Emergency backup and restore capabilities
Critical for recovering from ransomware attacks
"""
import os
import shutil
import logging
import asyncio
import hashlib
import zipfile
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional
import json

logger = logging.getLogger("BackupSystem")

class BackupSystem:
    """Emergency backup and recovery system for ransomware protection"""
    
    def __init__(self):
        self.backup_directory = Path.home() / "ransomware_backups"
        self.critical_directories = [
            str(Path.home() / "Documents"),
            str(Path.home() / "Desktop"),
            str(Path.home() / "Downloads"), 
            str(Path.home() / "Pictures"),
            str(Path.home() / "Videos"),
        ]
        self.backup_history = []
        self.max_backups = 10  # Keep last 10 backups
        
        self._initialize_backup_dir()
        logger.info("💾 Backup & Recovery System initialized")
    
    def _initialize_backup_dir(self):
        """Initialize backup directory"""
        try:
            self.backup_directory.mkdir(exist_ok=True)
            # Secure the backup directory
            os.chmod(self.backup_directory, 0o700)
            logger.info(f"✅ Backup directory ready: {self.backup_directory}")
        except Exception as e:
            logger.error(f"❌ Backup directory initialization failed: {e}")
    
    async def create_emergency_backup(self, backup_name: str = None) -> Dict:
        """Create an emergency backup of critical directories"""
        try:
            if not backup_name:
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                backup_name = f"emergency_backup_{timestamp}"
            
            backup_path = self.backup_directory / backup_name
            backup_path.mkdir(exist_ok=True)
            
            backup_stats = {
                "backup_name": backup_name,
                "timestamp": datetime.now().isoformat(),
                "backup_path": str(backup_path),
                "directories_backed_up": [],
                "total_files": 0,
                "total_size": 0,
                "status": "in_progress"
            }
            
            total_files = 0
            total_size = 0
            
            for directory in self.critical_directories:
                dir_path = Path(directory)
                if dir_path.exists():
                    dir_backup_path = backup_path / dir_path.name
                    dir_backup_path.mkdir(exist_ok=True)
                    
                    dir_files, dir_size = await self._backup_directory(dir_path, dir_backup_path)
                    
                    backup_stats["directories_backed_up"].append({
                        "directory": directory,
                        "files_backed_up": dir_files,
                        "size_bytes": dir_size
                    })
                    
                    total_files += dir_files
                    total_size += dir_size
            
            # Create backup manifest
            backup_stats["total_files"] = total_files
            backup_stats["total_size"] = total_size
            backup_stats["status"] = "completed"
            
            manifest_path = backup_path / "backup_manifest.json"
            with open(manifest_path, 'w') as f:
                json.dump(backup_stats, f, indent=2)
            
            # Add to history
            self.backup_history.append(backup_stats)
            
            # Clean up old backups
            await self._cleanup_old_backups()
            
            logger.info(f"✅ Emergency backup created: {backup_name} ({total_files} files, {total_size/1024/1024:.1f} MB)")
            
            return {
                "success": True,
                "backup_name": backup_name,
                "backup_path": str(backup_path),
                "files_backed_up": total_files,
                "total_size_bytes": total_size,
                "total_size_mb": total_size / 1024 / 1024,
                "directories": [d["directory"] for d in backup_stats["directories_backed_up"]],
                "message": f"Emergency backup created: {total_files} files"
            }
            
        except Exception as e:
            logger.error(f"❌ Emergency backup failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "message": "Backup creation failed"
            }
    
    async def _backup_directory(self, source_dir: Path, target_dir: Path) -> tuple[int, int]:
        """Backup a single directory and return (file_count, total_size)"""
        file_count = 0
        total_size = 0
        
        try:
            for item in source_dir.rglob('*'):
                if item.is_file():
                    try:
                        # Create relative path
                        relative_path = item.relative_to(source_dir)
                        target_file = target_dir / relative_path
                        
                        # Create parent directories if needed
                        target_file.parent.mkdir(parents=True, exist_ok=True)
                        
                        # Copy file
                        shutil.copy2(item, target_file)
                        
                        file_count += 1
                        total_size += item.stat().st_size
                        
                    except Exception as e:
                        logger.warning(f"⚠️ Could not backup {item}: {e}")
                        continue
        
        except Exception as e:
            logger.error(f"❌ Directory backup failed for {source_dir}: {e}")
        
        return file_count, total_size
    
    async def restore_from_backup(self, backup_name: str, restore_path: str = None) -> Dict:
        """Restore files from a backup"""
        try:
            backup_path = self.backup_directory / backup_name
            if not backup_path.exists():
                return {"success": False, "error": f"Backup '{backup_name}' not found"}
            
            if not restore_path:
                restore_path = str(Path.home())
            
            restore_stats = {
                "backup_name": backup_name,
                "restore_path": restore_path,
                "files_restored": 0,
                "directories_restored": [],
                "status": "in_progress"
            }
            
            total_files = 0
            
            # Restore each directory from backup
            for item in backup_path.iterdir():
                if item.is_dir() and item.name != "system_files":
                    original_dir = Path(restore_path) / item.name
                    files_restored = await self._restore_directory(item, original_dir)
                    
                    restore_stats["directories_restored"].append({
                        "directory": item.name,
                        "files_restored": files_restored
                    })
                    
                    total_files += files_restored
            
            restore_stats["files_restored"] = total_files
            restore_stats["status"] = "completed"
            
            logger.info(f"✅ Backup restored: {backup_name} -> {restore_path} ({total_files} files)")
            
            return {
                "success": True,
                "backup_name": backup_name,
                "restore_path": restore_path,
                "files_restored": total_files,
                "directories_restored": [d["directory"] for d in restore_stats["directories_restored"]],
                "message": f"Restored {total_files} files from backup"
            }
            
        except Exception as e:
            logger.error(f"❌ Backup restoration failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "message": "Backup restoration failed"
            }
    
    async def _restore_directory(self, backup_dir: Path, target_dir: Path) -> int:
        """Restore a single directory from backup"""
        files_restored = 0
        
        try:
            for item in backup_dir.rglob('*'):
                if item.is_file():
                    try:
                        # Create relative path
                        relative_path = item.relative_to(backup_dir)
                        target_file = target_dir / relative_path
                        
                        # Create parent directories if needed
                        target_file.parent.mkdir(parents=True, exist_ok=True)
                        
                        # Copy file back
                        shutil.copy2(item, target_file)
                        
                        files_restored += 1
                        
                    except Exception as e:
                        logger.warning(f"⚠️ Could not restore {item}: {e}")
                        continue
        
        except Exception as e:
            logger.error(f"❌ Directory restoration failed for {backup_dir}: {e}")
        
        return files_restored
    
    async def _cleanup_old_backups(self):
        """Remove old backups to save space"""
        try:
            backups = []
            for item in self.backup_directory.iterdir():
                if item.is_dir():
                    backups.append((item.stat().st_mtime, item))
            
            # Sort by modification time (oldest first)
            backups.sort(key=lambda x: x[0])
            
            # Remove oldest backups if we have more than max_backups
            while len(backups) > self.max_backups:
                old_backup = backups.pop(0)[1]
                shutil.rmtree(old_backup)
                logger.info(f"🗑️ Removed old backup: {old_backup.name}")
        
        except Exception as e:
            logger.error(f"❌ Backup cleanup failed: {e}")
    
    async def get_backup_status(self) -> Dict:
        """Get current backup system status"""
        try:
            backups = []
            total_size = 0
            
            for item in self.backup_directory.iterdir():
                if item.is_dir():
                    backup_size = await self._calculate_directory_size(item)
                    total_size += backup_size
                    
                    backups.append({
                        "name": item.name,
                        "size_bytes": backup_size,
                        "size_mb": backup_size / 1024 / 1024,
                        "created_time": datetime.fromtimestamp(item.stat().st_mtime).isoformat()
                    })
            
            return {
                "backup_directory": str(self.backup_directory),
                "total_backups": len(backups),
                "total_backup_size_bytes": total_size,
                "total_backup_size_mb": total_size / 1024 / 1024,
                "critical_directories": self.critical_directories,
                "available_backups": backups,
                "max_backups": self.max_backups,
                "backup_history_count": len(self.backup_history)
            }
            
        except Exception as e:
            logger.error(f"❌ Backup status check failed: {e}")
            return {"error": str(e)}
    
    async def _calculate_directory_size(self, directory: Path) -> int:
        """Calculate total size of a directory"""
        total_size = 0
        for item in directory.rglob('*'):
            if item.is_file():
                total_size += item.stat().st_size
        return total_size
    
    async def create_system_snapshot(self) -> Dict:
        """Create a quick system snapshot (metadata only)"""
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            snapshot_name = f"system_snapshot_{timestamp}"
            snapshot_path = self.backup_directory / snapshot_name
            snapshot_path.mkdir(exist_ok=True)
            
            snapshot_data = {
                "snapshot_name": snapshot_name,
                "timestamp": datetime.now().isoformat(),
                "system_info": await self._get_system_info(),
                "file_metadata": {}
            }
            
            # Collect file metadata (not the actual files)
            for directory in self.critical_directories:
                dir_path = Path(directory)
                if dir_path.exists():
                    snapshot_data["file_metadata"][directory] = await self._collect_file_metadata(dir_path)
            
            # Save snapshot
            snapshot_file = snapshot_path / "system_snapshot.json"
            with open(snapshot_file, 'w') as f:
                json.dump(snapshot_data, f, indent=2)
            
            logger.info(f"📸 System snapshot created: {snapshot_name}")
            
            return {
                "success": True,
                "snapshot_name": snapshot_name,
                "snapshot_path": str(snapshot_path),
                "message": "System snapshot created successfully"
            }
            
        except Exception as e:
            logger.error(f"❌ System snapshot failed: {e}")
            return {"success": False, "error": str(e)}
    
    async def _get_system_info(self) -> Dict:
        """Get current system information"""
        import psutil
        import socket
        
        return {
            "hostname": socket.gethostname(),
            "system_time": datetime.now().isoformat(),
            "disk_usage": {partition.mountpoint: {
                "total_gb": partition.total // (1024**3),
                "used_gb": partition.used // (1024**3),
                "free_gb": partition.free // (1024**3)
            } for partition in psutil.disk_partitions()},
            "memory_usage": {
                "total_gb": psutil.virtual_memory().total // (1024**3),
                "available_gb": psutil.virtual_memory().available // (1024**3)
            }
        }
    
    async def _collect_file_metadata(self, directory: Path) -> List[Dict]:
        """Collect metadata for files in directory"""
        metadata = []
        
        try:
            for item in directory.rglob('*'):
                if item.is_file():
                    try:
                        stat = item.stat()
                        metadata.append({
                            "path": str(item),
                            "size_bytes": stat.st_size,
                            "modified_time": stat.st_mtime,
                            "file_hash": self._calculate_file_hash(item) if stat.st_size < 10*1024*1024 else "skipped"  # Skip large files
                        })
                    except Exception:
                        continue
        
        except Exception as e:
            logger.warning(f"⚠️ Metadata collection failed for {directory}: {e}")
        
        return metadata
    
    def _calculate_file_hash(self, file_path: Path) -> str:
        """Calculate MD5 hash of a file"""
        try:
            hasher = hashlib.md5()
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except:
            return "error"

# Global instance
backup_system = BackupSystem()
