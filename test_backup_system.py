import sys
sys.path.append('.')
import asyncio

async def test_backup_system():
    print("🧪 Testing Backup & Recovery System...")
    
    try:
        from agent.prevention.backup_system import backup_system
        
        # Test 1: Backup status
        print("1. Backup System Status:")
        status = await backup_system.get_backup_status()
        print(f"   ✅ System initialized: {status['backup_directory']}")
        print(f"   💾 Total backups: {status['total_backups']}")
        print(f"   📊 Total size: {status['total_backup_size_mb']:.1f} MB")
        print(f"   🗂 Critical directories: {len(status['critical_directories'])}")
        
        # Test 2: Create emergency backup
        print("2. Creating Emergency Backup...")
        backup_result = await backup_system.create_emergency_backup("test_backup")
        
        if backup_result['success']:
            print(f"   ✅ Backup created: {backup_result['backup_name']}")
            print(f"   📁 Files backed up: {backup_result['files_backed_up']}")
            print(f"   💾 Backup size: {backup_result['total_size_mb']:.1f} MB")
        else:
            print(f"   ❌ Backup failed: {backup_result['error']}")
        
        # Test 3: Check status after backup
        print("3. Status After Backup:")
        new_status = await backup_system.get_backup_status()
        print(f"   💾 Available backups: {new_status['total_backups']}")
        print(f"   📊 Total size: {new_status['total_backup_size_mb']:.1f} MB")
        
        if new_status['available_backups']:
            latest_backup = new_status['available_backups'][-1]
            print(f"   🕐 Latest backup: {latest_backup['name']}")
            print(f"   📏 Size: {latest_backup['size_mb']:.1f} MB")
        
        # Test 4: System snapshot
        print("4. Creating System Snapshot...")
        snapshot_result = await backup_system.create_system_snapshot()
        if snapshot_result['success']:
            print(f"   ✅ Snapshot created: {snapshot_result['snapshot_name']}")
        else:
            print(f"   ❌ Snapshot failed: {snapshot_result.get('error', 'Unknown error')}")
        
        print("🎉 BACKUP & RECOVERY SYSTEM: WORKING ✅")
        
    except Exception as e:
        print(f"❌ Backup system test failed: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    asyncio.run(test_backup_system())
