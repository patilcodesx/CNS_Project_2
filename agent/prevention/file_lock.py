import os
import fcntl
from typing import List

class FileLockSystem:
    def __init__(self):
        self.locked_files = set()
    
    def lock_directory(self, directory_path: str) -> bool:
        """Lock a directory to prevent modifications"""
        try:
            # Create a lock file in the directory
            lock_file = os.path.join(directory_path, ".cns_lock")
            with open(lock_file, 'w') as f:
                f.write("Directory locked by CNS Agent")
            
            self.locked_files.add(directory_path)
            return True
        except Exception as e:
            print(f"Error locking directory {directory_path}: {e}")
            return False
    
    def lock_file(self, file_path: str) -> bool:
        """Lock a specific file"""
        try:
            # Change file permissions to read-only
            os.chmod(file_path, 0o444)
            self.locked_files.add(file_path)
            return True
        except Exception as e:
            print(f"Error locking file {file_path}: {e}")
            return False
    
    def unlock_file(self, file_path: str) -> bool:
        """Unlock a previously locked file"""
        try:
            os.chmod(file_path, 0o644)
            self.locked_files.discard(file_path)
            return True
        except Exception as e:
            print(f"Error unlocking file {file_path}: {e}")
            return False
    
    def get_locked_files(self) -> List[str]:
        """Get list of currently locked files"""
        return list(self.locked_files)
