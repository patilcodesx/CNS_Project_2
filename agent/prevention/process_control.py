import psutil
import os
import signal
from typing import List, Dict

class ProcessController:
    def __init__(self):
        self.killed_processes = set()
    
    def kill_process(self, pid: int, process_name: str) -> bool:
        """Kill a suspicious process"""
        try:
            process = psutil.Process(pid)
            process.terminate()
            
            # Wait for process to terminate
            try:
                process.wait(timeout=5)
            except psutil.TimeoutExpired:
                process.kill()
            
            self.killed_processes.add(pid)
            return True
            
        except psutil.NoSuchProcess:
            return False
        except Exception as e:
            print(f"Error killing process {pid}: {e}")
            return False
    
    def kill_process_by_name(self, process_name: str) -> List[int]:
        """Kill all processes with given name"""
        killed_pids = []
        for proc in psutil.process_iter(['pid', 'name']):
            if proc.info['name'] and process_name.lower() in proc.info['name'].lower():
                if self.kill_process(proc.info['pid'], proc.info['name']):
                    killed_pids.append(proc.info['pid'])
        return killed_pids
    
    def block_process_execution(self, process_name: str) -> bool:
        """Block future execution of a process"""
        # This would require more advanced techniques
        # For now, just log the attempt
        print(f"Would block execution of: {process_name}")
        return True
    
    def get_killed_processes(self) -> List[int]:
        """Get list of recently killed processes"""
        return list(self.killed_processes)
