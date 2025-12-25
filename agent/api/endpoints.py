from fastapi import APIRouter, HTTPException, BackgroundTasks
from typing import List, Dict
import psutil
from agent.api.models import DetectionResult, SystemStatus, DefenseCommand
from agent.detection.ensemble_detector import EnsembleDetector
from agent.prevention.process_control import ProcessController
from agent.prevention.file_lock import FileLockSystem
from agent.prevention.backup import BackupSystem
from agent.zero_trust.zero_trust_enforcer import ZeroTrustEnforcer
from agent.utils.feature_extraction import FeatureExtractor

router = APIRouter()

# Initialize components
detector = EnsembleDetector()
process_controller = ProcessController()
file_lock = FileLockSystem()
backup_system = BackupSystem()
zero_trust = ZeroTrustEnforcer()
feature_extractor = FeatureExtractor()

@router.post("/detect/scan-process", response_model=DetectionResult)
async def scan_process(pid: int):
    """Scan a specific process for ransomware indicators"""
    try:
        process_info = {}
        try:
            process = psutil.Process(pid)
            process_info = {
                'pid': pid,
                'name': process.name(),
                'cpu_percent': process.cpu_percent(),
                'memory_percent': process.memory_percent(),
                'cmdline': process.cmdline()
            }
        except psutil.NoSuchProcess:
            raise HTTPException(status_code=404, detail="Process not found")
        
        features = feature_extractor.extract_process_features(process_info)
        result = detector.detect(features, process_info)
        
        return result
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")

@router.post("/prevent/kill-process")
async def kill_process(pid: int):
    """Kill a suspicious process"""
    try:
        process_name = "unknown"
        try:
            process = psutil.Process(pid)
            process_name = process.name()
        except psutil.NoSuchProcess:
            raise HTTPException(status_code=404, detail="Process not found")
        
        success = process_controller.kill_process(pid, process_name)
        
        return {
            "success": success,
            "message": f"Process {process_name} (PID: {pid}) {'terminated' if success else 'failed to terminate'}"
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Process termination failed: {str(e)}")

@router.post("/prevent/lock-directory")
async def lock_directory(path: str):
    """Lock a directory to prevent modifications"""
    try:
        success = file_lock.lock_directory(path)
        
        return {
            "success": success,
            "message": f"Directory {path} {'locked' if success else 'failed to lock'}"
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Directory lock failed: {str(e)}")

@router.post("/prevent/backup-emergency")
async def emergency_backup(paths: List[str]):
    """Create emergency backup of specified paths"""
    try:
        backup_path = backup_system.emergency_backup(paths)
        
        return {
            "success": bool(backup_path),
            "backup_path": backup_path,
            "message": f"Emergency backup {'created' if backup_path else 'failed'}"
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Backup failed: {str(e)}")

@router.get("/zero-trust/whitelist")
async def get_whitelist():
    """Get current whitelist"""
    try:
        whitelist = zero_trust.get_whitelist()
        return {"whitelist": whitelist}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get whitelist: {str(e)}")

@router.post("/zero-trust/enforce")
async def enforce_zero_trust():
    """Enable zero-trust enforcement"""
    try:
        zero_trust.enable()
        return {"message": "Zero-trust enforcement enabled"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to enable zero-trust: {str(e)}")

@router.get("/status", response_model=SystemStatus)
async def get_system_status():
    """Get current system status"""
    try:
        # Get system information
        cpu_percent = psutil.cpu_percent()
        memory = psutil.virtual_memory()
        processes = list(psutil.process_iter())
        
        return SystemStatus(
            agent_id="PC-A",
            status="HEALTHY",
            threat_level="LOW",
            active_processes=len(processes),
            network_connections=0,  # Simplified
            last_scan="2024-01-01T00:00:00",
            resource_usage={
                "cpu": cpu_percent,
                "memory": memory.percent,
                "disk": 0  # Simplified
            }
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to get status: {str(e)}")

@router.post("/execute-central-command")
async def execute_central_command(command: DefenseCommand):
    """Execute a command from central hub"""
    try:
        # Log the command
        print(f"Executing central command: {command.command_type}")
        print(f"Actions: {command.actions}")
        print(f"Target agents: {command.target_agents}")
        
        # Execute actions
        results = []
        for action in command.actions:
            if action == "block_smb":
                # Block SMB ports
                success = True  # Simplified
                results.append({"action": action, "success": success})
            elif action == "enable_zt":
                zero_trust.enable()
                results.append({"action": action, "success": True})
            elif action == "backup_critical":
                critical_paths = ["/home/kali/Documents", "/home/kali/Desktop"]
                backup_path = backup_system.emergency_backup(critical_paths)
                results.append({"action": action, "success": bool(backup_path)})
        
        return {
            "success": True,
            "command_id": command.incident_id,
            "results": results
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Command execution failed: {str(e)}")

@router.get("/intelligence/reports")
async def generate_threat_report():
    """Generate threat intelligence report"""
    try:
        report = {
            "timestamp": "2024-01-01T00:00:00",
            "threats_detected": 0,
            "prevention_actions": process_controller.get_killed_processes(),
            "locked_files": file_lock.get_locked_files(),
            "available_backups": backup_system.list_backups()
        }
        return report
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Report generation failed: {str(e)}")
