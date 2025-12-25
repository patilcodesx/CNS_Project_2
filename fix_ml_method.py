import re

# Read the dashboard_agent.py file
with open('dashboard_agent.py', 'r') as f:
    content = f.read()

# Find the DashboardAgent class and add the missing method
class_pattern = r'(class DashboardAgent:.*?)(def \w+\(self)'

def add_ml_method(match):
    class_content = match.group(1)
    next_method = match.group(2)
    
    # Add the analyze_process_ml method
    ml_method = '''
    def analyze_process_ml(self, process_data):
        """Analyze process using REAL machine learning models"""
        return real_ml_detector.analyze_process_ml(process_data)
    
    '''
    
    return class_content + ml_method + next_method

# Replace in content
new_content = re.sub(class_pattern, add_ml_method, content, flags=re.DOTALL)

if new_content != content:
    with open('dashboard_agent.py', 'w') as f:
        f.write(new_content)
    print("✅ Added analyze_process_ml method to DashboardAgent class")
else:
    print("⚠️  Method might already exist or pattern not matched")

# Verify the method was added
if 'def analyze_process_ml(self, process_data):' in new_content:
    print("✅ Method verified in file")
else:
    print("❌ Method not found after addition")
