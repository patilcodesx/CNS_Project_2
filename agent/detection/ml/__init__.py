"""
ML Detection Module with Real Models
"""
from .real_ml_detector import real_ml_detector, RealMLDetector

# Check if old MLDetector exists and import conditionally
try:
    from .ml_detector import MLDetector
except ImportError:
    # Create a fallback if the old class doesn't exist
    class MLDetector:
        def analyze_process(self, process_data):
            return {"threat_score": 0.0, "error": "Fallback detector"}
    
    print("⚠️ Using fallback MLDetector - old class not found")

__all__ = ['real_ml_detector', 'RealMLDetector', 'MLDetector']
