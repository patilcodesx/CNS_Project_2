#!/usr/bin/env python3
"""
ULTRA SIMPLE Ransomware Agent - Guaranteed Working
"""
from fastapi import FastAPI
import uvicorn
import psutil
import logging
import os
from datetime import datetime
from typing import Dict

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("UltraSimpleAgent")

app = FastAPI(title="Ultra Simple Ransomware Agent", version="1.0")

@app.get("/")
async def root():
    return {
        "message": "🛡️ ULTRA SIMPLE Ransomware Agent - ACTIVE",
        "status": "operational",
        "port": 8084,
        "features": ["Process Detection", "Basic ML Analysis"]
    }

@app.get("/health")
async def health():
    return {"status": "healthy", "timestamp": datetime.now().isoformat()}

@app.get("/api/v1/detect/ml-scan")
async def ml_scan():
    """Simple ML-like process scan"""
    results = []
    
    for proc in psutil.process_iter(['pid', 'name']):
        try:
            process = psutil.Process(proc.info['pid'])
            name = process.name().lower()
            
            # Simple ML-like scoring
            threat_score = 0.0
            
            # Check for suspicious names
            suspicious_terms = ['crypto', 'encrypt', 'ransom', 'locker']
            for term in suspicious_terms:
                if term in name:
                    threat_score += 0.6
                    break
            
            # Check CPU usage
            if process.cpu_percent() > 80:
                threat_score += 0.2
            
            if threat_score > 0.3:
                threat_level = "HIGH" if threat_score > 0.6 else "MEDIUM"
                results.append({
                    "pid": proc.info['pid'],
                    "name": process.name(),
                    "threat_score": round(threat_score, 2),
                    "threat_level": threat_level,
                    "cpu_percent": process.cpu_percent(),
                    "timestamp": datetime.now().isoformat()
                })
                
        except:
            continue
    
    return {
        "scan_timestamp": datetime.now().isoformat(),
        "processes_analyzed": len(results),
        "ml_analysis_results": results
    }

@app.post("/api/v1/detect/analyze-process-ml")
async def analyze_process_ml(pid: int):
    """Analyze specific process"""
    try:
        process = psutil.Process(pid)
        name = process.name().lower()
        
        threat_score = 0.0
        if any(term in name for term in ['crypto', 'encrypt', 'ransom']):
            threat_score = 0.8
        
        return {
            "pid": pid,
            "name": process.name(),
            "threat_score": threat_score,
            "threat_level": "HIGH" if threat_score > 0.5 else "LOW",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        return {"error": str(e)}

@app.get("/api/v1/ml/status")
async def ml_status():
    return {
        "ml_detector": "active",
        "model_type": "simple_heuristic",
        "status": "operational"
    }

if __name__ == "__main__":
    logger.info("🚀 STARTING ULTRA SIMPLE AGENT on http://localhost:8084")
    logger.info("📚 API Docs: http://localhost:8084/docs")
    uvicorn.run(app, host="0.0.0.0", port=8084, log_level="info")
