"""
REAL ML Models for Ransomware Detection
Replaces simple heuristic scoring with actual trained models
"""
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.cluster import DBSCAN
import logging
import asyncio
from datetime import datetime, timedelta
import json
import os
import psutil

logger = logging.getLogger("RealMLDetector")

class RealMLDetector:
    """Actual ML implementation with trained models for ransomware detection"""
    
    def __init__(self):
        self.supervised_model = None
        self.anomaly_model = None
        self.slow_ransomware_model = None
        self.scaler = StandardScaler()
        self.behavior_baseline = {}
        self.time_series_data = {}
        self.model_initialized = False
        
        # Feature names for ML models
        self.feature_names = [
            'cpu_usage', 'memory_usage', 'num_threads', 'num_handles',
            'io_read_bytes', 'io_write_bytes', 'network_connections',
            'process_age_seconds', 'parent_process_cpu', 'child_processes_count',
            'suspicious_name_score', 'file_operations_rate', 'entropy_level'
        ]
        
        # Initialize models
        self._initialize_models()
        logger.info("🤖 Real ML Detector initialized with actual trained models")
    
    def _initialize_models(self):
        """Initialize and train ML models"""
        try:
            # Create synthetic training data (in real scenario, this would be from historical data)
            X_train, y_train = self._generate_training_data()
            
            # Train Supervised Model (Random Forest)
            self.supervised_model = RandomForestClassifier(
                n_estimators=100,
                max_depth=10,
                random_state=42,
                class_weight='balanced'
            )
            self.supervised_model.fit(X_train, y_train)
            
            # Train Unsupervised Anomaly Model (Isolation Forest)
            self.anomaly_model = IsolationForest(
                contamination=0.1,
                random_state=42
            )
            self.anomaly_model.fit(X_train)
            
            # Initialize time-series analysis for slow ransomware
            self._initialize_slow_ransomware_detector()
            
            self.model_initialized = True
            logger.info("✅ ML Models trained and ready")
            
        except Exception as e:
            logger.error(f"❌ Model training failed: {e}")
            # Fallback to simple model
            self._initialize_fallback_model()
    
    def _generate_training_data(self):
        """Generate synthetic training data for demonstration"""
        # In production, this would load from historical ransomware datasets
        np.random.seed(42)
        n_samples = 1000
        
        # Normal process behavior (class 0)
        normal_data = np.column_stack([
            np.random.normal(15, 10, n_samples),    # cpu_usage (low)
            np.random.normal(20, 15, n_samples),    # memory_usage (low)
            np.random.normal(5, 3, n_samples),      # num_threads
            np.random.normal(50, 20, n_samples),    # num_handles
            np.random.normal(1000, 500, n_samples), # io_read_bytes
            np.random.normal(500, 300, n_samples),  # io_write_bytes
            np.random.normal(3, 2, n_samples),      # network_connections
            np.random.normal(300, 200, n_samples),  # process_age_seconds
            np.random.normal(10, 8, n_samples),     # parent_process_cpu
            np.random.normal(1, 1, n_samples),      # child_processes_count
            np.random.normal(0.1, 0.1, n_samples),  # suspicious_name_score
            np.random.normal(5, 3, n_samples),      # file_operations_rate
            np.random.normal(0.3, 0.2, n_samples)   # entropy_level
        ])
        
        # Ransomware-like behavior (class 1)
        malware_data = np.column_stack([
            np.random.normal(85, 15, n_samples),    # cpu_usage (high)
            np.random.normal(75, 20, n_samples),    # memory_usage (high)
            np.random.normal(25, 10, n_samples),    # num_threads (high)
            np.random.normal(200, 50, n_samples),   # num_handles (high)
            np.random.normal(10000, 5000, n_samples), # io_read_bytes (high)
            np.random.normal(8000, 4000, n_samples), # io_write_bytes (high)
            np.random.normal(15, 8, n_samples),     # network_connections (high)
            np.random.normal(30, 20, n_samples),    # process_age_seconds (low)
            np.random.normal(5, 4, n_samples),      # parent_process_cpu (low)
            np.random.normal(5, 3, n_samples),      # child_processes_count (high)
            np.random.normal(0.8, 0.2, n_samples),  # suspicious_name_score (high)
            np.random.normal(50, 20, n_samples),    # file_operations_rate (high)
            np.random.normal(0.8, 0.1, n_samples)   # entropy_level (high)
        ])
        
        X = np.vstack([normal_data, malware_data])
        y = np.hstack([np.zeros(n_samples), np.ones(n_samples)])
        
        return X, y
    
    def _initialize_slow_ransomware_detector(self):
        """Initialize time-series analysis for slow ransomware detection"""
        self.slow_ransomware_data = {}
        self.suspicion_scores = {}
        
    def extract_features(self, process_data):
        """Extract comprehensive features for ML models"""
        try:
            features = np.array([
                process_data.get('cpu_percent', 0),
                process_data.get('memory_percent', 0),
                process_data.get('num_threads', 1),
                process_data.get('num_handles', 10),
                process_data.get('io_read_bytes', 0),
                process_data.get('io_write_bytes', 0),
                process_data.get('num_connections', 0),
                process_data.get('create_time', 0),
                process_data.get('parent_cpu', 0),
                process_data.get('children_count', 0),
                self._calculate_name_suspicion(process_data.get('name', '')),
                process_data.get('file_ops_rate', 0),
                self._calculate_entropy(process_data)
            ]).reshape(1, -1)
            
            return features
        except Exception as e:
            logger.error(f"Feature extraction error: {e}")
            return np.zeros((1, len(self.feature_names)))
    
    def _calculate_name_suspicion(self, process_name):
        """Calculate process name suspicion score"""
        suspicious_terms = ['crypt', 'lock', 'encrypt', 'ransom', 'bitcoin', 
                          'tor', 'hidden', 'secret', 'payload', 'virus']
        process_lower = process_name.lower()
        
        score = 0.0
        for term in suspicious_terms:
            if term in process_lower:
                score += 0.2
        return min(score, 1.0)
    
    def _calculate_entropy(self, process_data):
        """Calculate behavioral entropy"""
        # Simulate entropy calculation based on resource usage patterns
        cpu = process_data.get('cpu_percent', 0)
        memory = process_data.get('memory_percent', 0)
        io = process_data.get('io_write_bytes', 0) / 1024  # KB
        
        # High entropy when resources are high and unpredictable
        entropy = (cpu / 100) * 0.4 + (memory / 100) * 0.3 + min(io / 1000, 1) * 0.3
        return entropy
    
    def analyze_process_ml(self, process_data):
        """Real ML analysis using all three detection layers"""
        if not self.model_initialized:
            return self._fallback_analysis(process_data)
        
        try:
            features = self.extract_features(process_data)
            
            # Layer 1: Supervised ML Detection
            supervised_score = self.supervised_model.predict_proba(features)[0][1]
            
            # Layer 2: Unsupervised Anomaly Detection
            anomaly_score = -self.anomaly_model.score_samples(features)[0]  # Convert to positive score
            
            # Layer 3: Slow Ransomware Detection
            slow_ransomware_score = self._detect_slow_ransomware(process_data, features)
            
            # Ensemble scoring
            final_score = self._ensemble_scoring(supervised_score, anomaly_score, slow_ransomware_score)
            
            result = {
                'threat_score': final_score,
                'supervised_ml_score': supervised_score,
                'anomaly_score': anomaly_score,
                'slow_ransomware_score': slow_ransomware_score,
                'confidence': max(supervised_score, anomaly_score),
                'features_used': self.feature_names,
                'model_type': 'REAL_ML_ENSEMBLE'
            }
            
            logger.info(f"🤖 ML Analysis: {process_data.get('name', 'unknown')} - Score: {final_score:.3f}")
            return result
            
        except Exception as e:
            logger.error(f"ML analysis error: {e}")
            return self._fallback_analysis(process_data)
    
    def _detect_slow_ransomware(self, process_data, features):
        """Detect slow/long-running ransomware patterns"""
        pid = process_data.get('pid')
        process_name = process_data.get('name', 'unknown')
        
        if pid not in self.slow_ransomware_data:
            self.slow_ransomware_data[pid] = []
            self.suspicion_scores[pid] = 0.0
        
        # Add current observation
        self.slow_ransomware_data[pid].append({
            'timestamp': datetime.now(),
            'features': features[0],
            'cpu': process_data.get('cpu_percent', 0),
            'memory': process_data.get('memory_percent', 0),
            'io': process_data.get('io_write_bytes', 0)
        })
        
        # Keep only last 30 minutes of data
        cutoff_time = datetime.now() - timedelta(minutes=30)
        self.slow_ransomware_data[pid] = [
            obs for obs in self.slow_ransomware_data[pid] 
            if obs['timestamp'] > cutoff_time
        ]
        
        if len(self.slow_ransomware_data[pid]) < 5:
            return 0.0  # Not enough data
        
        # Analyze patterns over time
        return self._analyze_temporal_patterns(pid, process_name)
    
    def _analyze_temporal_patterns(self, pid, process_name):
        """Analyze temporal patterns for slow ransomware"""
        observations = self.slow_ransomware_data[pid]
        
        if len(observations) < 5:
            return 0.0
        
        # Calculate trend metrics
        cpu_trend = self._calculate_trend([obs['cpu'] for obs in observations])
        memory_trend = self._calculate_trend([obs['memory'] for obs in observations])
        io_trend = self._calculate_trend([obs['io'] for obs in observations])
        
        # Slow ransomware indicators
        suspicion_score = 0.0
        
        # Gradual resource increase (stealthy behavior)
        if 0.1 < cpu_trend < 0.5:  # Slow increase
            suspicion_score += 0.3
        if 0.1 < memory_trend < 0.5:
            suspicion_score += 0.3
        if io_trend > 0.2:  # Consistent IO increase
            suspicion_score += 0.4
        
        # Update cumulative suspicion
        self.suspicion_scores[pid] = min(1.0, self.suspicion_scores[pid] + suspicion_score * 0.1)
        
        return self.suspicion_scores[pid]
    
    def _calculate_trend(self, values):
        """Calculate trend of a time series"""
        if len(values) < 2:
            return 0.0
        x = np.arange(len(values))
        slope = np.polyfit(x, values, 1)[0]
        return slope / (max(values) + 1)  # Normalize
    
    def _ensemble_scoring(self, supervised_score, anomaly_score, slow_score):
        """Combine scores from all ML layers"""
        # Weighted ensemble
        final_score = (
            supervised_score * 0.5 +      # Supervised ML (most reliable)
            anomaly_score * 0.3 +         # Anomaly detection
            slow_score * 0.2              # Slow ransomware detection
        )
        return min(final_score, 1.0)
    
    def _initialize_fallback_model(self):
        """Initialize simple fallback model"""
        logger.warning("🔄 Using fallback heuristic model")
        self.model_initialized = True
    
    def _fallback_analysis(self, process_data):
        """Fallback analysis if ML models fail"""
        # Your existing heuristic scoring
        score = 0.0
        name = process_data.get('name', '').lower()
        
        if any(term in name for term in ['crypt', 'lock', 'encrypt', 'ransom']):
            score += 0.4
        if process_data.get('cpu_percent', 0) > 80:
            score += 0.3
        if process_data.get('memory_percent', 0) > 70:
            score += 0.3
        
        return {
            'threat_score': min(score, 1.0),
            'supervised_ml_score': score,
            'anomaly_score': score,
            'slow_ransomware_score': 0.0,
            'confidence': 0.7,
            'features_used': ['fallback_heuristics'],
            'model_type': 'FALLBACK_HEURISTIC'
        }

# Global instance
real_ml_detector = RealMLDetector()
