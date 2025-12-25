from typing import Dict, List
from datetime import datetime, timedelta
from agent.api.models import DetectionResult, ThreatLevel

class SlowRansomwareDetector:
    def __init__(self):
        self.suspicion_history = []
        self.max_history_hours = 24
        self.slow_attack_threshold = 50  # Accumulated suspicion points
    
    def detect(self, current_suspicion: float, process_info: Dict) -> DetectionResult:
        """Detect slow ransomware attacks through accumulation"""
        timestamp = datetime.now()
        
        # Add current suspicion to history
        self.suspicion_history.append({
            'timestamp': timestamp,
            'suspicion': current_suspicion,
            'process': process_info.get('name', 'unknown')
        })
        
        # Clean old entries
        self._clean_old_entries()
        
        # Calculate accumulated suspicion
        accumulated_suspicion = self._calculate_accumulated_suspicion()
        
        if accumulated_suspicion > self.slow_attack_threshold:
            threat_level = ThreatLevel.HIGH
            confidence = min(1.0, accumulated_suspicion / 100)
        else:
            threat_level = ThreatLevel.LOW
            confidence = 0.3
        
        return DetectionResult(
            threat_level=threat_level,
            confidence=confidence,
            suspicion_score=accumulated_suspicion,
            description="Slow ransomware detection",
            evidence={
                'accumulated_suspicion': accumulated_suspicion,
                'history_size': len(self.suspicion_history),
                'time_window_hours': self.max_history_hours
            }
        )
    
    def _clean_old_entries(self):
        """Remove entries older than max history"""
        cutoff_time = datetime.now() - timedelta(hours=self.max_history_hours)
        self.suspicion_history = [
            entry for entry in self.suspicion_history 
            if entry['timestamp'] > cutoff_time
        ]
    
    def _calculate_accumulated_suspicion(self) -> float:
        """Calculate total suspicion over time window"""
        return sum(entry['suspicion'] for entry in self.suspicion_history)
