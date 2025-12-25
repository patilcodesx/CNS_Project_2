#!/usr/bin/env python3
"""
Ensemble ML Detector - Combines multiple ML approaches
"""
import logging
from datetime import datetime
from typing import Dict, List
import numpy as np

logger = logging.getLogger("EnsembleMLDetector")

class EnsembleMLDetector:
    """Combines multiple ML detection strategies"""
    
    def __init__(self):
        from agent.detection.ml.ml_detector import MLRansomwareDetector
        
        self.ml_detector = MLRansomwareDetector()
        self.detection_history = []
        self.behavioral_baseline = {}
        
        logger.info("🎯 Ensemble ML Detector initialized")
    
    def comprehensive_analysis(self, process_info: Dict, 
                             file_context: List = None,
                             network_context: List = None) -> Dict:
        """Comprehensive ML-based analysis with multiple techniques"""
        
        # 1. Traditional ML analysis
        ml_result = self.ml_detector.analyze_process_ml(
            process_info, file_context, network_context
        )
        
        # 2. Behavioral anomaly detection
        behavioral_result = self._behavioral_anomaly_detection(process_info)
        
        # 3. Pattern-based detection
        pattern_result = self._pattern_based_detection(process_info)
        
        # 4. Combine results
        combined_result = self._combine_detection_results(
            ml_result, behavioral_result, pattern_result
        )
        
        # Store in history
        self.detection_history.append(combined_result)
        if len(self.detection_history) > 1000:
            self.detection_history.pop(0)
        
        return combined_result
    
    def _behavioral_anomaly_detection(self, process_info: Dict) -> Dict:
        """Behavioral anomaly detection based on historical patterns"""
        try:
            pid = process_info['pid']
            process_name = process_info['name']
            
            # Initialize baseline if not exists
            if process_name not in self.behavioral_baseline:
                self.behavioral_baseline[process_name] = {
                    'avg_cpu': process_info.get('cpu_percent', 0),
                    'avg_memory': process_info.get('memory_percent', 0),
                    'avg_threads': process_info.get('num_threads', 0),
                    'sample_count': 1
                }
                return {'anomaly_score': 0.0, 'is_anomalous': False}
            
            baseline = self.behavioral_baseline[process_name]
            
            # Calculate deviations
            cpu_dev = abs(process_info.get('cpu_percent', 0) - baseline['avg_cpu']) / max(baseline['avg_cpu'], 1)
            memory_dev = abs(process_info.get('memory_percent', 0) - baseline['avg_memory']) / max(baseline['avg_memory'], 1)
            threads_dev = abs(process_info.get('num_threads', 0) - baseline['avg_threads']) / max(baseline['avg_threads'], 1)
            
            # Combined anomaly score
            anomaly_score = (cpu_dev + memory_dev + threads_dev) / 3.0
            
            # Update baseline (moving average)
            n = baseline['sample_count']
            baseline['avg_cpu'] = (baseline['avg_cpu'] * n + process_info.get('cpu_percent', 0)) / (n + 1)
            baseline['avg_memory'] = (baseline['avg_memory'] * n + process_info.get('memory_percent', 0)) / (n + 1)
            baseline['avg_threads'] = (baseline['avg_threads'] * n + process_info.get('num_threads', 0)) / (n + 1)
            baseline['sample_count'] += 1
            
            return {
                'anomaly_score': min(1.0, anomaly_score),
                'is_anomalous': anomaly_score > 0.5,
                'deviations': {
                    'cpu': cpu_dev,
                    'memory': memory_dev,
                    'threads': threads_dev
                }
            }
            
        except Exception as e:
            logger.error(f"Behavioral anomaly detection error: {e}")
            return {'anomaly_score': 0.0, 'is_anomalous': False, 'error': str(e)}
    
    def _pattern_based_detection(self, process_info: Dict) -> Dict:
        """Pattern-based detection using known ransomware signatures"""
        ransomware_patterns = {
            'file_encryption': [
                'CreateFile', 'WriteFile', 'ReadFile', 'SetFileAttributes',
                'multiple_file_operations', 'rapid_file_changes'
            ],
            'network_communication': [
                'HTTP_POST', 'HTTPS', 'DNS_queries', 'encrypted_traffic'
            ],
            'persistence': [
                'registry_modification', 'scheduled_task', 'service_installation'
            ]
        }
        
        detected_patterns = []
        pattern_confidence = 0.0
        
        process_name = process_info.get('name', '').lower()
        cmdline = ' '.join(process_info.get('cmdline', [])).lower()
        
        # Check for encryption-related patterns
        encryption_indicators = ['encrypt', 'decrypt', 'crypto', 'aes', 'rsa']
        if any(indicator in cmdline for indicator in encryption_indicators):
            detected_patterns.append('file_encryption')
            pattern_confidence += 0.3
        
        # Check for suspicious process names
        suspicious_names = ['crypto', 'locker', 'ransom', 'bitcoin']
        if any(name in process_name for name in suspicious_names):
            detected_patterns.append('suspicious_name')
            pattern_confidence += 0.4
        
        # Check for high file activity
        if process_info.get('open_files', 0) > 50:
            detected_patterns.append('high_file_activity')
            pattern_confidence += 0.2
        
        return {
            'detected_patterns': detected_patterns,
            'pattern_confidence': min(1.0, pattern_confidence),
            'has_ransomware_patterns': len(detected_patterns) > 0
        }
    
    def _combine_detection_results(self, ml_result: Dict, 
                                 behavioral_result: Dict, 
                                 pattern_result: Dict) -> Dict:
        """Combine results from multiple detection methods"""
        
        # Extract confidence scores
        ml_confidence = ml_result['ml_analysis'].get('ensemble_confidence', 0.0)
        anomaly_confidence = behavioral_result.get('anomaly_score', 0.0)
        pattern_confidence = pattern_result.get('pattern_confidence', 0.0)
        
        # Weighted combination
        weights = {'ml': 0.5, 'anomaly': 0.3, 'pattern': 0.2}
        combined_confidence = (
            ml_confidence * weights['ml'] +
            anomaly_confidence * weights['anomaly'] +
            pattern_confidence * weights['pattern']
        )
        
        # Determine final threat level
        if combined_confidence > 0.7:
            threat_level = "CRITICAL"
        elif combined_confidence > 0.5:
            threat_level = "HIGH"
        elif combined_confidence > 0.3:
            threat_level = "MEDIUM"
        else:
            threat_level = "LOW"
        
        return {
            'process_info': ml_result['process_info'],
            'detection_components': {
                'machine_learning': ml_result,
                'behavioral_anomaly': behavioral_result,
                'pattern_based': pattern_result
            },
            'combined_confidence': round(combined_confidence, 3),
            'final_threat_level': threat_level,
            'recommendation': self._generate_recommendation(threat_level, combined_confidence),
            'timestamp': datetime.now().isoformat()
        }
    
    def _generate_recommendation(self, threat_level: str, confidence: float) -> str:
        """Generate action recommendation based on threat level"""
        recommendations = {
            "CRITICAL": "IMMEDIATE_TERMINATION_AND_ISOLATION",
            "HIGH": "TERMINATE_AND_INVESTIGATE",
            "MEDIUM": "MONITOR_AND_ANALYZE",
            "LOW": "CONTINUE_MONITORING"
        }
        return recommendations.get(threat_level, "CONTINUE_MONITORING")
    
    def scan_system_ml(self) -> Dict:
        """Perform ML-based scan of all processes"""
        import psutil
        
        results = []
        logger.info("🤖 Starting ML-based system scan...")
        
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                process = psutil.Process(proc.info['pid'])
                with process.oneshot():
                    process_info = {
                        "pid": process.pid,
                        "name": process.name(),
                        "cpu_percent": process.cpu_percent(),
                        "memory_percent": process.memory_percent(),
                        "create_time": datetime.fromtimestamp(process.create_time()),
                        "num_threads": process.num_threads(),
                        "open_files": len(process.open_files()) if process.open_files() else 0,
                        "connections": len(process.connections()) if process.connections() else 0,
                        "cmdline": process.cmdline()
                    }
                
                analysis = self.comprehensive_analysis(process_info)
                if analysis['final_threat_level'] in ['MEDIUM', 'HIGH', 'CRITICAL']:
                    results.append(analysis)
                    
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        return {
            'scan_timestamp': datetime.now().isoformat(),
            'processes_analyzed': len(results),
            'threats_detected': len([r for r in results if r['final_threat_level'] in ['HIGH', 'CRITICAL']]),
            'ml_analysis_results': results,
            'model_status': self.ml_detector.get_model_status()
        }
    
    def get_detection_stats(self) -> Dict:
        """Get detection statistics and performance metrics"""
        if not self.detection_history:
            return {'total_analyses': 0, 'average_confidence': 0.0}
        
        confidences = [r.get('combined_confidence', 0) for r in self.detection_history]
        threat_levels = [r.get('final_threat_level', 'LOW') for r in self.detection_history]
        
        return {
            'total_analyses': len(self.detection_history),
            'average_confidence': np.mean(confidences) if confidences else 0.0,
            'high_threat_count': sum(1 for level in threat_levels if level in ['HIGH', 'CRITICAL']),
            'model_status': self.ml_detector.get_model_status(),
            'behavioral_baselines': len(self.behavioral_baseline)
        }
