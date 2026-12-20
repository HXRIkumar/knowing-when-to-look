"""Settings, from the environment (prefix TRIAGE_). Pattern reused from Switchboard. The OpenAI key is never a field here."""
from functools import lru_cache
from pathlib import Path
from typing import Literal
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[1]

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix='TRIAGE_', extra='ignore')
    llm_mode: Literal['stub', 'replay', 'live'] = 'stub'
    agent_model: str = 'gpt-6-luna'
    judge_model: str = 'gpt-6.1-terra'
    reasoning_effort: str = 'none'
    service_tier: Literal['flex', 'default'] = 'flex'
    budget_usd: float = 0.95          # hard stop, below the project's $1 limit
    llm_timeout_s: float = 180.0
    data_dir: Path = ROOT / 'agent' / '.state'
    llm_cache_dir: Path = ROOT / 'agent' / 'recordings'

@lru_cache
def get_settings() -> Settings:
    s = Settings(); s.data_dir.mkdir(parents=True, exist_ok=True); return s
