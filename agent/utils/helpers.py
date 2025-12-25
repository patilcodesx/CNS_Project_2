import hashlib
import psutil
import os
from datetime import datetime
import logging

def calculate_file_hash(file_path: str) -> str:
    """Calculate MD5 hash of a file"""
    hash_md5 = hashlib.md5()
    try:
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_md5.update(chunk)
        return hash_md5.hexdigest()
    except Exception:
        return ""

def get_process_info(pid: int) -> dict:
    """Get detailed information about a process"""
    try:
        process = psutil.Process(pid)
        return {
            'pid': pid,
            'name': process.name(),
            'exe': process.exe(),
            'cmdline': process.cmdline(),
            'cpu_percent': process.cpu_percent(),
            'memory_percent': process.memory_percent(),
            'create_time': datetime.fromtimestamp(process.create_time()),
            'status': process.status()
        }
    except psutil.NoSuchProcess:
        return {}

def setup_logging():
    """Setup logging configuration"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler('agent/data/logs/agent.log'),
            logging.StreamHandler()
        ]
    )
    return logging.getLogger(__name__)

def is_suspicious_filename(filename: str) -> bool:
    """Check if filename contains suspicious patterns"""
    suspicious_patterns = [
        'crypto', 'encrypt', 'ransom', 'locker', 'decrypt',
        'bitcoin', 'wallet', 'payment', 'recover'
    ]
    return any(pattern in filename.lower() for pattern in suspicious_patterns)
