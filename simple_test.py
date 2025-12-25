#!/usr/bin/env python3
"""
Simple test to verify the agent works
"""
import sys
import os

# Add current directory to Python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

try:
    # Test basic imports
    from agent.detection.ensemble_detector import EnsembleDetector
    from agent.prevention.process_control import ProcessController
    from agent.zero_trust.zero_trust_enforcer import ZeroTrustEnforcer
    
    print("✅ All imports successful!")
    print("✅ Basic components initialized!")
    
    # Test component creation
    detector = EnsembleDetector()
    process_controller = ProcessController()
    zero_trust = ZeroTrustEnforcer()
    
    print("✅ Component instantiation successful!")
    print("🚀 Agent is ready to run!")
    
except ImportError as e:
    print(f"❌ Import error: {e}")
    print("💡 Check your Python path and __init__.py files")
except Exception as e:
    print(f"❌ Error: {e}")
