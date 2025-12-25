import websockets
import asyncio
import json
import logging
from typing import Dict, Any
from agent.api.models import AlertPayload, DefenseCommand

class CrossDeviceSubscriber:
    def __init__(self, central_url: str, agent_id: str):
        self.central_url = central_url
        self.agent_id = agent_id
        self.websocket = None
        self.connected = False
        self.logger = logging.getLogger(__name__)
    
    async def connect_to_central(self):
        """Connect to central hub via WebSocket"""
        try:
            self.websocket = await websockets.connect(f"{self.central_url}/{self.agent_id}")
            self.connected = True
            self.logger.info(f"Connected to central hub: {self.central_url}")
            
            # Start listening for messages
            asyncio.create_task(self._listen_for_commands())
            
        except Exception as e:
            self.logger.error(f"Failed to connect to central hub: {e}")
            self.connected = False
    
    async def send_alert(self, alert: AlertPayload):
        """Send alert to central hub"""
        if self.connected and self.websocket:
            try:
                await self.websocket.send(json.dumps({
                    "type": "ALERT",
                    "agent_id": self.agent_id,
                    "alert": alert.dict()
                }))
                self.logger.info("Alert sent to central hub")
            except Exception as e:
                self.logger.error(f"Failed to send alert: {e}")
                await self._reconnect()
    
    async def send_heartbeat(self, status: Dict[str, Any]):
        """Send heartbeat to central hub"""
        if self.connected and self.websocket:
            try:
                await self.websocket.send(json.dumps({
                    "type": "HEARTBEAT",
                    "agent_id": self.agent_id,
                    "status": status
                }))
            except Exception as e:
                self.logger.error(f"Failed to send heartbeat: {e}")
                await self._reconnect()
    
    async def _listen_for_commands(self):
        """Listen for commands from central hub"""
        try:
            async for message in self.websocket:
                await self._handle_central_message(message)
        except websockets.exceptions.ConnectionClosed:
            self.logger.warning("Connection to central hub closed")
            self.connected = False
            await self._reconnect()
        except Exception as e:
            self.logger.error(f"Error in command listener: {e}")
    
    async def _handle_central_message(self, message: str):
        """Handle incoming message from central hub"""
        try:
            data = json.loads(message)
            message_type = data.get("type")
            
            if message_type == "DEFENSE_COMMAND":
                command_data = data.get("command", {})
                command = DefenseCommand(**command_data)
                await self._execute_central_command(command)
                
            elif message_type == "POLICY_UPDATE":
                policies = data.get("policies", {})
                await self._update_policies(policies)
                
            elif message_type == "THREAT_INTEL":
                intelligence = data.get("intelligence", {})
                await self._process_threat_intel(intelligence)
                
        except Exception as e:
            self.logger.error(f"Error handling central message: {e}")
    
    async def _execute_central_command(self, command: DefenseCommand):
        """Execute command received from central hub"""
        self.logger.info(f"Executing central command: {command.command_type}")
        # This would integrate with prevention system
        # For now, just log the command
        print(f"Central Command: {command.dict()}")
    
    async def _update_policies(self, policies: Dict[str, Any]):
        """Update local policies based on central directives"""
        self.logger.info("Updating policies from central hub")
        print(f"Policy updates: {policies}")
    
    async def _process_threat_intel(self, intelligence: Dict[str, Any]):
        """Process threat intelligence from central hub"""
        self.logger.info("Processing threat intelligence from central")
        print(f"Threat intelligence: {intelligence}")
    
    async def _reconnect(self):
        """Attempt to reconnect to central hub"""
        self.logger.info("Attempting to reconnect to central hub...")
        await asyncio.sleep(5)  # Wait before reconnecting
        await self.connect_to_central()
    
    async def disconnect(self):
        """Disconnect from central hub"""
        if self.websocket:
            await self.websocket.close()
        self.connected = False
    
    def is_connected(self) -> bool:
        """Check if connected to central hub"""
        return self.connected
