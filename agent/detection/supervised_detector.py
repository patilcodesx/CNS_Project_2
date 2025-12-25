import numpy as np
from typing import Dict, Any
from agent.api.models import DetectionResult, ThreatLevel

class SupervisedDetector:
    def __init__(self):
        self.model = None  # Would be loaded from trained model
        self.feature_names = [
            'cpu_usage', 'memory_usage', 'process_age_hours', 
            'cmdline_length', 'has_suspicious_args'
        ]
    
    def detect(self, features: Dict[str, float]) -> DetectionResult:
        """Detect threats using supervised learning"""
        # Mock detection logic - replace with actual ML model
        threat_score = self._calculate_threat_score(features)
        
        if threat_score > 0.8:
            threat_level = ThreatLevel.CRITICAL
            confidence = threat_score
        elif threat_score > 0.6:
            threat_level = ThreatLevel.HIGH
            confidence = threat_score
        elif threat_score > 0.4:
            threat_level = ThreatLevel.MEDIUM
            confidence = threat_score
        else:
            threat_level = ThreatLevel.LOW
            confidence = 1 - threat_score
        
        return DetectionResult(
            threat_level=threat_level,
            confidence=confidence,
            suspicion_score=threat_score * 100,
            description="Supervised ML detection",
            evidence=features
        )
    
    def _calculate_threat_score(self, features: Dict[str, float]) -> float:
        """Calculate threat score based on features"""
        score = 0.0
        
        # High CPU usage
        if features.get('cpu_usage', 0) > 80:
            score += 0.3
        
        # Suspicious command line arguments
        if features.get('has_suspicious_args', False):
            score += 0.4
        
        # Young process with high resource usage
        if features.get('process_age_hours', 24) < 0.1 and features.get('cpu_usage', 0) > 50:
            score += 0.3
        
        return min(1.0, score)
