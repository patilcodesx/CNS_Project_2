#!/usr/bin/env python3
"""
Admin Console for AI Ransomware Agent
Run with: python monitoring_dashboard/admin_console.py
"""

import requests
import json
import time
from datetime import datetime

class AdminConsole:
    def __init__(self, base_url="http://localhost:8080"):
        self.base_url = base_url
        self.api_base = f"{base_url}/api/v1"
    
    def get_status(self):
        """Get system status"""
        try:
            response = requests.get(f"{self.api_base}/status")
            return response.json()
        except Exception as e:
            return {"error": str(e)}
    
    def scan_process(self, pid: int):
        """Scan a specific process"""
        try:
            response = requests.post(f"{self.api_base}/detect/scan-process", params={"pid": pid})
            return response.json()
        except Exception as e:
            return {"error": str(e)}
    
    def kill_process(self, pid: int):
        """Kill a process"""
        try:
            response = requests.post(f"{self.api_base}/prevent/kill-process", params={"pid": pid})
            return response.json()
        except Exception as e:
            return {"error": str(e)}
    
    def get_whitelist(self):
        """Get zero-trust whitelist"""
        try:
            response = requests.get(f"{self.api_base}/zero-trust/whitelist")
            return response.json()
        except Exception as e:
            return {"error": str(e)}
    
    def generate_report(self):
        """Generate threat report"""
        try:
            response = requests.get(f"{self.api_base}/intelligence/reports")
            return response.json()
        except Exception as e:
            return {"error": str(e)}
    
    def display_status(self):
        """Display system status"""
        status = self.get_status()
        print("\n" + "="*50)
        print("🛡️  AI RANSOMWARE AGENT - ADMIN CONSOLE")
        print("="*50)
        
        if "error" in status:
            print(f"❌ Error: {status['error']}")
            return
        
        print(f"Agent ID: {status.get('agent_id', 'Unknown')}")
        print(f"Status: {status.get('status', 'Unknown')}")
        print(f"Threat Level: {status.get('threat_level', 'Unknown')}")
        print(f"Active Processes: {status.get('active_processes', 0)}")
        
        resource_usage = status.get('resource_usage', {})
        print(f"CPU Usage: {resource_usage.get('cpu', 0):.1f}%")
        print(f"Memory Usage: {resource_usage.get('memory', 0):.1f}%")
        
        print("\nQuick Actions:")
        print("1. Scan System")
        print("2. View Whitelist")
        print("3. Generate Report")
        print("4. Exit")
    
    def run_console(self):
        """Run the admin console interface"""
        while True:
            self.display_status()
            choice = input("\nSelect action (1-4): ").strip()
            
            if choice == "1":
                pid = input("Enter PID to scan (or 'all' for system scan): ").strip()
                if pid.lower() == 'all':
                    print("System scan would be implemented here")
                else:
                    try:
                        result = self.scan_process(int(pid))
                        print(f"Scan Result: {json.dumps(result, indent=2)}")
                    except ValueError:
                        print("Invalid PID")
            
            elif choice == "2":
                whitelist = self.get_whitelist()
                print(f"Whitelist: {json.dumps(whitelist, indent=2)}")
            
            elif choice == "3":
                report = self.generate_report()
                print(f"Threat Report: {json.dumps(report, indent=2)}")
            
            elif choice == "4":
                print("Exiting admin console...")
                break
            
            else:
                print("Invalid choice")
            
            input("\nPress Enter to continue...")

if __name__ == "__main__":
    console = AdminConsole()
    console.run_console()
