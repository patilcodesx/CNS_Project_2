from fastapi import WebSocket
from typing import List, Dict
import json
from agent.api.models import AlertPayload

class WebSocketManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []
    
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
    
    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
    
    async def send_alert(self, alert: AlertPayload):
        """Send alert to all connected clients"""
        message = {
            "type": "ALERT",
            "alert": alert.dict()
        }
        for connection in self.active_connections:
            await connection.send_text(json.dumps(message))
    
    async def send_system_status(self, status: Dict):
        """Send system status to all connected clients"""
        message = {
            "type": "STATUS_UPDATE",
            "status": status
        }
        for connection in self.active_connections:
            await connection.send_text(json.dumps(message))
    
    async def broadcast(self, message: Dict):
        """Broadcast any message to all connected clients"""
        for connection in self.active_connections:
            await connection.send_text(json.dumps(message))
