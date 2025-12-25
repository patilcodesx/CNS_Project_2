import psutil
import os
from typing import Dict, List
import math

class FeatureExtractor:
    @staticmethod
    def extract_process_features(process_info: dict) -> Dict[str, float]:
        """Extract features from process information"""
        features = {}
        
        # CPU and Memory features
        features['cpu_usage'] = process_info.get('cpu_percent', 0)
        features['memory_usage'] = process_info.get('memory_percent', 0)
        
        # Process age in hours
        if 'create_time' in process_info:
            process_age = (psutil.datetime.datetime.now() - process_info['create_time']).total_seconds() / 3600
            features['process_age_hours'] = process_age
        
        # Command line features
        cmdline = process_info.get('cmdline', [])
        features['cmdline_length'] = len(cmdline)
        features['has_suspicious_args'] = any(
            any(pattern in arg.lower() for pattern in ['crypto', 'encrypt', 'ransom'])
            for arg in cmdline
        )
        
        return features
    
    @staticmethod
    def extract_file_features(file_path: str) -> Dict[str, float]:
        """Extract features from file operations"""
        features = {}
        
        try:
            stat = os.stat(file_path)
            features['file_size_mb'] = stat.st_size / (1024 * 1024)
            features['file_age_hours'] = (psutil.datetime.datetime.now().timestamp() - stat.st_mtime) / 3600
            
            # Entropy estimation (simplified)
            if stat.st_size > 0:
                features['entropy_estimate'] = min(8.0, math.log2(stat.st_size))
            else:
                features['entropy_estimate'] = 0
                
        except OSError:
            features['file_size_mb'] = 0
            features['file_age_hours'] = 0
            features['entropy_estimate'] = 0
        
        return features
    
    @staticmethod
    def extract_network_features(connections: List[dict]) -> Dict[str, float]:
        """Extract features from network connections"""
        features = {}
        
        features['total_connections'] = len(connections)
        features['foreign_connections'] = sum(1 for conn in connections if conn.get('status') == 'ESTABLISHED')
        features['suspicious_ports'] = sum(1 for conn in connections if conn.get('lport') in [445, 139, 135])
        
        return features
