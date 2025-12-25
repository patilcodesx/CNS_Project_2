from typing import Dict, Any, List
import numpy as np
from agent.api.models import DetectionResult, ThreatLevel

class AnomalyDetector:
    def __init__(self):
        self.normal_baseline = {
            'avg_cpu_usage': 20.0,
            'avg_memory_usage': 15.0,
            'avg_process_age': 2.0
        }
        self.deviation_threshold = 2.0  # Standard deviations
    
    def detect(self, features: Dict[str, float], historical_data: List[Dict] = None) -> DetectionResult:
        """Detect anomalies in system behavior"""
        anomaly_score = self._calculate_anomaly_score(features)
        
        if anomaly_score > 0.7:
            threat_level = ThreatLevel.HIGH
        elif anomaly_score > 0.5:
            threat_level = ThreatLevel.MEDIUM
        else:
            threat_level = ThreatLevel.LOW
        
        return DetectionResult(
            threat_level=threat_level,
            confidence=anomaly_score,
            suspicion_score=anomaly_score * 100,
            description="Anomaly detection",
            evidence={
                'features': features,
                'anomaly_score': anomaly_score,
                'baseline': self.normal_baseline
            }
        )
    
    def _calculate_anomaly_score(self, features: Dict[str, float]) -> float:
        """Calculate anomaly score based on deviation from baseline"""
        score = 0.0
        factors = 0
        
        # CPU usage anomaly
        if 'cpu_usage' in features:
            cpu_deviation = abs(features['cpu_usage'] - self.normal_baseline['avg_cpu_usage']) / 10
            score += min(1.0, cpu_deviation)
            factors += 1
        
        # Memory usage anomaly
        if 'memory_usage' in features:
            mem_deviation = abs(features['memory_usage'] - self.normal_baseline['avg_memory_usage']) / 10
            score += min(1.0, mem_deviation)
            factors += 1
        
        # Process age anomaly (very young process)
        if 'process_age_hours' in features:
            if features['process_age_hours'] < 0.01:  # Very young process
                score += 0.5
            factors += 1
        
        return score / factors if factors > 0 else 0.0
    
    def update_baseline(self, new_data: List[Dict]):
        """Update normal behavior baseline"""
        # Implement baseline updating logic
        pass
