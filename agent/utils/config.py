import yaml
import os
from typing import Dict, Any

class ConfigManager:
    _instance = None
    _config = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(ConfigManager, cls).__new__(cls)
            cls._load_config()
        return cls._instance
    
    @classmethod
    def _load_config(cls):
        config_path = "config.yaml"
        if os.path.exists(config_path):
            with open(config_path, 'r') as file:
                cls._config = yaml.safe_load(file)
        else:
            cls._config = {}
    
    def get(self, key: str, default=None) -> Any:
        keys = key.split('.')
        value = self._config
        for k in keys:
            value = value.get(k, {})
        return value if value != {} else default
    
    def get_agent_id(self) -> str:
        return self.get('agent.id', 'unknown-agent')
    
    def get_central_urls(self) -> Dict[str, str]:
        return {
            'websocket': self.get('agent.central_hub_url'),
            'api': self.get('agent.central_api_url')
        }

config = ConfigManager()
