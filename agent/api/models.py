from pydantic import BaseModel
from typing import List, Dict, Optional, Any
from datetime import datetime
from enum import Enum

class ThreatLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class AgentStatus(str, Enum):
    HEALTHY = "HEALTHY"
    SUSPICIOUS = "SUSPICIOUS"
    INFECTED_CONTAINED = "INFECTED_CONTAINED"
    INFECTED_ACTIVE = "INFECTED_ACTIVE"

class DetectionResult(BaseModel):
    threat_level: ThreatLevel
    confidence: float
    suspicion_score: float
    detected_process: Optional[str] = None
    description: str
    evidence: Dict[str, Any]

class AlertPayload(BaseModel):
    agent_id: str
    status: AgentStatus
    threat_level: ThreatLevel
    malware_process: Optional[str] = None
    detection_confidence: float
    suspicion_score: float
    actions_taken: List[str]
    forensic_data: Dict[str, Any]
    timestamp: datetime = None

    def __init__(self, **data):
        super().__init__(**data)
        if self.timestamp is None:
            self.timestamp = datetime.now()

class DefenseCommand(BaseModel):
    target_agents: List[str]
    command_type: str
    actions: List[str]
    duration_minutes: int
    priority: str
    incident_id: str

class SystemStatus(BaseModel):
    agent_id: str
    status: AgentStatus
    threat_level: ThreatLevel
    active_processes: int
    network_connections: int
    last_scan: datetime
    resource_usage: Dict[str, float]
