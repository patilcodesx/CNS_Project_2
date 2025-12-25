import requests
import json

def test_ml_integration():
    print("🧪 Testing Real ML Integration...")
    
    # Test the ML scan endpoint
    try:
        response = requests.get("http://localhost:8088/api/v1/detect/ml-scan")
        data = response.json()
        
        print(f"✅ ML Scan Status: {data.get('status')}")
        print(f"📊 Processes analyzed: {len(data.get('processes', []))}")
        
        # Check if any process uses real ML
        real_ml_count = 0
        for proc in data.get('processes', []):
            if proc.get('model_type') == 'REAL_ML_ENSEMBLE':
                real_ml_count += 1
                print(f"🎯 REAL ML DETECTED: {proc['name']} - Score: {proc.get('threat_score', 0):.3f}")
        
        if real_ml_count > 0:
            print(f"✅ SUCCESS: {real_ml_count} processes analyzed with REAL ML models!")
        else:
            print("⚠️  No processes using REAL ML models found")
            
    except Exception as e:
        print(f"❌ Test failed: {e}")

if __name__ == "__main__":
    test_ml_integration()
