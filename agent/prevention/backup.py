import os
import shutil
from datetime import datetime
from typing import List

class BackupSystem:
    def __init__(self, backup_base_path: str = "agent/data/backups"):
        self.backup_base_path = backup_base_path
        os.makedirs(backup_base_path, exist_ok=True)
    
    def emergency_backup(self, file_paths: List[str]) -> str:
        """Create emergency backup of critical files"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_dir = os.path.join(self.backup_base_path, f"emergency_{timestamp}")
        os.makedirs(backup_dir, exist_ok=True)
        
        backed_up_files = []
        
        for file_path in file_paths:
            if os.path.exists(file_path):
                try:
                    if os.path.isfile(file_path):
                        # Copy file to backup directory
                        backup_path = os.path.join(backup_dir, os.path.basename(file_path))
                        shutil.copy2(file_path, backup_path)
                        backed_up_files.append(file_path)
                    elif os.path.isdir(file_path):
                        # Copy directory to backup
                        dir_name = os.path.basename(file_path.rstrip('/'))
                        backup_path = os.path.join(backup_dir, dir_name)
                        shutil.copytree(file_path, backup_path)
                        backed_up_files.append(file_path)
                except Exception as e:
                    print(f"Error backing up {file_path}: {e}")
        
        return backup_dir
    
    def restore_backup(self, backup_path: str, target_path: str) -> bool:
        """Restore files from backup"""
        try:
            if os.path.exists(target_path):
                # Create backup of current state before restore
                current_backup = self.emergency_backup([target_path])
            
            if os.path.isfile(backup_path):
                shutil.copy2(backup_path, target_path)
            elif os.path.isdir(backup_path):
                if os.path.exists(target_path):
                    shutil.rmtree(target_path)
                shutil.copytree(backup_path, target_path)
            
            return True
        except Exception as e:
            print(f"Error restoring backup: {e}")
            return False
    
    def list_backups(self) -> List[str]:
        """List all available backups"""
        try:
            return [d for d in os.listdir(self.backup_base_path) 
                   if os.path.isdir(os.path.join(self.backup_base_path, d))]
        except Exception:
            return []
