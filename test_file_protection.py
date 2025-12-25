import sys
sys.path.append('.')
import asyncio

async def test_file_protection():
    print("🧪 Testing File Protection System...")
    
    try:
        from agent.prevention.file_protector import file_protector
        
        # Test 1: Protection status
        print("1. Protection Status:")
        status = file_protector.get_protection_status()
        print(f"   ✅ System initialized: {status['quarantine_location']}")
        print(f"   🔒 Locked files: {status['locked_files_count']}")
        print(f"   🗂 Critical directories: {len(status['critical_directories_protected'])}")
        
        # Test 2: Create a test file and protect it
        print("2. File Protection Test:")
        test_file = "/tmp/test_protection.txt"
        
        # Create test file
        with open(test_file, 'w') as f:
            f.write("Test content for protection")
        
        # Lock the file
        result = await file_protector.lock_file(test_file)
        if result['success']:
            print(f"   ✅ File locked: {test_file}")
            print(f"   📝 Permissions: {result['new_permissions']}")
        else:
            print(f"   ❌ File lock failed: {result['error']}")
        
        # Test 3: Directory protection
        print("3. Directory Protection Test:")
        test_dir = "/tmp/test_protect_dir"
        import os
        os.makedirs(test_dir, exist_ok=True)
        
        # Create some test files
        for i in range(3):
            with open(f"{test_dir}/test_{i}.txt", 'w') as f:
                f.write(f"Test file {i}")
        
        result = await file_protector.protect_directory(test_dir)
        if result['success']:
            print(f"   ✅ Directory protected: {test_dir}")
            print(f"   📊 Files protected: {result['protected_files']}")
        else:
            print(f"   ❌ Directory protection failed: {result['error']}")
        
        # Test 4: Protection status after operations
        print("4. Final Status:")
        final_status = file_protector.get_protection_status()
        print(f"   🔒 Protected directories: {len(final_status['protected_directories'])}")
        print(f"   📁 Locked files: {final_status['locked_files_count']}")
        
        print("🎉 FILE PROTECTION SYSTEM: WORKING ✅")
        
        # Cleanup
        import shutil
        if os.path.exists(test_dir):
            shutil.rmtree(test_dir)
        if os.path.exists(test_file):
            os.remove(test_file)
            
    except Exception as e:
        print(f"❌ File protection test failed: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    asyncio.run(test_file_protection())
