#!/usr/bin/env python3
"""
Process Validator - Real-time process execution validation
"""
import psutil
import logging
import asyncio
from datetime import datetime
from typing import Dict, List
import time

logger = logging.getLogger("ProcessValidator")

class ProcessValidator:
    """Real-time process validation and enforcement"""
    
    def __init__(self, policy_manager):
        self.policy_manager = policy_manager
        self.validated_processes = {}
        self.blocked_processes = set()
        self.validation_history = []
        
        logger.info("🔍 Process Validator initialized")
    
    async def validate_running_processes(self):
        """Validate all currently running processes"""
        results = []
        logger.info("🔍 Validating all running processes...")
        
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                process = psutil.Process(proc.info['pid'])
                process_info = self._get_process_info(process)
                validation_result = self.policy_manager.validate_process_execution(process_info)
                
                results.append({
                    "process_info": process_info,
                    "validation_result": validation_result
                })
                
                # Track blocked processes
                if not validation_result["allowed"]:
                    self.blocked_processes.add(proc.info['pid'])
                    await self._handle_blocked_process(process, validation_result)
                
                # Store validation history
                self.validation_history.append({
                    "timestamp": datetime.now().isoformat(),
                    "process_info": process_info,
                    "validation_result": validation_result
                })
                
                # Keep history manageable
                if len(self.validation_history) > 1000:
                    self.validation_history.pop(0)
                    
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        return results
    
    def validate_single_process(self, pid: int) -> Dict:
        """Validate a single process"""
        try:
            process = psutil.Process(pid)
            process_info = self._get_process_info(process)
            validation_result = self.policy_manager.validate_process_execution(process_info)
            
            result = {
                "process_info": process_info,
                "validation_result": validation_result
            }
            
            # Handle blocked process
            if not validation_result["allowed"]:
                self.blocked_processes.add(pid)
                asyncio.create_task(self._handle_blocked_process(process, validation_result))
            
            return result
            
        except Exception as e:
            return {"error": str(e), "pid": pid}
    
    def _get_process_info(self, process) -> Dict:
        """Get detailed process information for validation"""
        with process.oneshot():
            try:
                cmdline = process.cmdline()
            except:
                cmdline = []
                
            try:
                open_files = len(process.open_files()) if process.open_files() else 0
            except:
                open_files = 0
                
            try:
                connections = len(process.connections()) if process.connections() else 0
            except:
                connections = 0
        
        return {
            "pid": process.pid,
            "name": process.name(),
            "exe": process.exe(),
            "cmdline": cmdline,
            "cpu_percent": process.cpu_percent(),
            "memory_percent": process.memory_percent(),
            "create_time": datetime.fromtimestamp(process.create_time()),
            "status": process.status(),
            "username": process.username(),
            "num_threads": process.num_threads(),
            "open_files": open_files,
            "connections": connections
        }
    
    async def _handle_blocked_process(self, process, validation_result: Dict):
        """Handle a blocked process (terminate and log)"""
        try:
            process_name = process.name()
            process_pid = process.pid
            
            # Terminate the process
            process.terminate()
            
            logger.warning(f"🛑 TERMINATED blocked process: {process_name} (PID: {process_pid})")
            logger.warning(f"   Violations: {', '.join(validation_result['violations'])}")
            
            # Log the termination
            termination_log = {
                "timestamp": datetime.now().isoformat(),
                "action": "PROCESS_TERMINATED",
                "process_name": process_name,
                "process_pid": process_pid,
                "violations": validation_result["violations"],
                "risk_score": validation_result["risk_score"]
            }
            
            # Store in validation history
            self.validation_history.append(termination_log)
            
        except Exception as e:
            logger.error(f"❌ Failed to terminate process {process.pid}: {e}")
    
    def get_validation_stats(self) -> Dict:
        """Get validation statistics"""
        total_validations = len(self.validation_history)
        blocked_processes = len([v for v in self.validation_history 
                               if v.get('validation_result', {}).get('allowed') == False])
        
        return {
            "total_validations": total_validations,
            "blocked_processes": blocked_processes,
            "currently_blocked": len(self.blocked_processes),
            "timestamp": datetime.now().isoformat()
        }
    
    def get_recent_validations(self, limit: int = 50) -> List[Dict]:
        """Get recent validation results"""
        return self.validation_history[-limit:] if self.validation_history else []
