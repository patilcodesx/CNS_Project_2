#!/usr/bin/env python3
"""
File System Monitor - Real-time file activity monitoring
"""
import os
import time
import hashlib
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from datetime import datetime
import logging

logger = logging.getLogger("FileMonitor")

class RansomwareFileHandler(FileSystemEventHandler):
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.suspicious_patterns = [
            '.encrypted', '.locked', '.crypto', '.ransom', 
            '.locky', '.cerber', '.cryptolocker'
        ]
        self.rapid_changes = {}
        
    def on_modified(self, event):
        if not event.is_directory:
            self._analyze_file_event(event.src_path, "MODIFIED")
    
    def on_created(self, event):
        if not event.is_directory:
            self._analyze_file_event(event.src_path, "CREATED")
    
    def on_deleted(self, event):
        if not event.is_directory:
            self._analyze_file_event(event.src_path, "DELETED")
    
    def _analyze_file_event(self, file_path, event_type):
        try:
            filename = os.path.basename(file_path).lower()
            
            # Check for suspicious file extensions
            for pattern in self.suspicious_patterns:
                if pattern in filename:
                    self.alert_callback({
                        "type": "SUSPICIOUS_FILE",
                        "file_path": file_path,
                        "event_type": event_type,
                        "pattern": pattern,
                        "threat_level": "HIGH",
                        "timestamp": datetime.now().isoformat()
                    })
                    return
            
            # Check for rapid modifications (encryption pattern)
            current_time = time.time()
            if file_path in self.rapid_changes:
                time_diff = current_time - self.rapid_changes[file_path]
                if time_diff < 2.0:  # Multiple changes within 2 seconds
                    self.alert_callback({
                        "type": "RAPID_FILE_CHANGES",
                        "file_path": file_path,
                        "event_type": event_type,
                        "changes_per_second": 1/time_diff,
                        "threat_level": "MEDIUM",
                        "timestamp": datetime.now().isoformat()
                    })
            
            self.rapid_changes[file_path] = current_time
            
        except Exception as e:
            logger.error(f"Error analyzing file event: {e}")

class FileMonitor:
    def __init__(self, alert_callback, watch_paths=None):
        self.alert_callback = alert_callback
        self.watch_paths = watch_paths or [
            os.path.expanduser("~/Documents"),
            os.path.expanduser("~/Desktop"), 
            os.path.expanduser("~/Downloads")
        ]
        self.observer = Observer()
        self.handler = RansomwareFileHandler(alert_callback)
        
    def start(self):
        """Start file system monitoring"""
        for path in self.watch_paths:
            if os.path.exists(path):
                self.observer.schedule(self.handler, path, recursive=True)
                logger.info(f"📁 Monitoring directory: {path}")
        
        self.observer.start()
        logger.info("🔄 File system monitoring started")
    
    def stop(self):
        """Stop file system monitoring"""
        self.observer.stop()
        self.observer.join()
        logger.info("🛑 File system monitoring stopped")
