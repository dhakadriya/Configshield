"""Configuration stored in ~/.configshield/config.yaml (override with CONFIGSHIELD_HOME)."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

import yaml


def home_dir() -> Path:
    return Path(os.environ.get("CONFIGSHIELD_HOME", Path.home() / ".configshield")).expanduser()


def config_path() -> Path:
    return home_dir() / "config.yaml"


@dataclass
class LLMConfig:
    # provider: "none" (built-in template explanations) or "openai-compatible"
    # (works with OpenAI, Groq, OpenRouter, a local Ollama server, ...)
    provider: str = "none"
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    api_key_env: str = "CONFIGSHIELD_LLM_API_KEY"  # the key itself is never stored in the file


@dataclass
class SMTPConfig:
    # Defaults suit Gmail: create an "app password" and put it in the environment variable below.
    host: str = "smtp.gmail.com"
    port: int = 587
    username: str = ""
    sender: str = ""                       # "From" address; defaults to username
    password_env: str = "CONFIGSHIELD_SMTP_PASSWORD"  # the password itself is never stored in the file
    starttls: bool = True
    ssl: bool = False                      # implicit TLS (port 465)
    auto_notify: bool = True               # e-mail an asset's client when a scan finds something new


@dataclass
class Config:
    database_url: str = ""
    jwt_secret: str = ""
    extra_policy_dirs: list[str] = field(default_factory=list)
    llm: LLMConfig = field(default_factory=LLMConfig)
    smtp: SMTPConfig = field(default_factory=SMTPConfig)

    @property
    def db_url(self) -> str:
        return os.environ.get("CONFIGSHIELD_DATABASE_URL") or self.database_url or f"sqlite:///{home_dir() / 'configshield.db'}"


def load_config() -> Config:
    p = config_path()
    if not p.exists():
        return Config()
    data = yaml.safe_load(p.read_text()) or {}
    llm = LLMConfig(**{k: v for k, v in (data.pop("llm", None) or {}).items() if k in LLMConfig.__dataclass_fields__})
    smtp = SMTPConfig(**{k: v for k, v in (data.pop("smtp", None) or {}).items() if k in SMTPConfig.__dataclass_fields__})
    known = {k: v for k, v in data.items() if k in Config.__dataclass_fields__}
    return Config(llm=llm, smtp=smtp, **known)


def save_config(cfg: Config) -> Path:
    home_dir().mkdir(parents=True, exist_ok=True)
    data = {
        "database_url": cfg.database_url,
        "jwt_secret": cfg.jwt_secret,
        "extra_policy_dirs": cfg.extra_policy_dirs,
        "llm": cfg.llm.__dict__,
        "smtp": cfg.smtp.__dict__,
    }
    p = config_path()
    p.write_text(yaml.safe_dump(data, sort_keys=False))
    try:
        p.chmod(0o600)
    except OSError:
        pass
    return p


def ensure_config() -> Config:
    cfg = load_config()
    changed = not config_path().exists()
    if not cfg.jwt_secret:
        cfg.jwt_secret = secrets.token_urlsafe(48)
        changed = True
    if changed:
        save_config(cfg)
    return cfg
