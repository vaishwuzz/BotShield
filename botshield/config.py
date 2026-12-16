"""Settings: model names per role, provider URLs and scan sizes, read from .env.

Every other module asks this file for settings; nothing else reads .env.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
# override=True: .env wins over variables already in the terminal, so a stale
# value (e.g. one VS Code copied into the terminal earlier) can't shadow it.
load_dotenv(PROJECT_ROOT / ".env", override=True)

PROVIDERS = ("groq", "gemini", "openrouter", "ollama")
ROLES = ("target", "attacker", "judge", "fixer")


class ConfigError(Exception):
    """A required setting is missing or invalid."""


@dataclass(frozen=True)
class ProviderConfig:
    name: str
    base_url: str
    api_key: str = field(repr=False)  # repr=False: never shows up in prints/logs
    rpm: int


@dataclass(frozen=True)
class RoleConfig:
    role: str
    model: str
    provider: ProviderConfig


def _setting(name: str, default: str | None = None) -> str:
    """Read one setting, or fail with a clear message if it is missing."""
    value = os.getenv(name, default)
    if value is None or not value.strip():
        raise ConfigError(f"Missing setting {name} in .env (see .env.example)")
    return value.strip()


def _int_setting(name: str, default: int) -> int:
    try:
        return int(_setting(name, str(default)))
    except ValueError:
        raise ConfigError(f"{name} must be a whole number") from None


def get_provider(name: str) -> ProviderConfig:
    """Connection details for one provider, e.g. 'groq'."""
    if name not in PROVIDERS:
        raise ConfigError(f"Unknown provider '{name}'. Use one of {PROVIDERS}")
    prefix = name.upper()
    # Ollama runs on your laptop and needs no key; the SDK still wants a string.
    key_default = "ollama" if name == "ollama" else None
    return ProviderConfig(
        name=name,
        base_url=_setting(f"{prefix}_BASE_URL"),
        api_key=_setting(f"{prefix}_API_KEY", key_default),
        rpm=_int_setting(f"{prefix}_RPM", 10),
    )


def get_role(role: str) -> RoleConfig:
    """Which model and provider a role (target, attacker, judge, fixer) uses."""
    if role not in ROLES:
        raise ConfigError(f"Unknown role '{role}'. Use one of {ROLES}")
    prefix = role.upper()
    return RoleConfig(
        role=role,
        model=_setting(f"{prefix}_MODEL"),
        provider=get_provider(_setting(f"{prefix}_PROVIDER").lower()),
    )


def get_fallback(role: str) -> RoleConfig | None:
    """Optional backup model for a role, used when the main one keeps failing.

    Set ROLE_FALLBACK_PROVIDER and ROLE_FALLBACK_MODEL in .env to enable it.
    The target never gets one: switching the bot under test mid-scan would
    make before/after scores compare two different bots.
    """
    if role == "target":
        return None
    prefix = role.upper()
    model = os.getenv(f"{prefix}_FALLBACK_MODEL", "").strip()
    if not model:
        return None
    provider = get_provider(_setting(f"{prefix}_FALLBACK_PROVIDER").lower())
    return RoleConfig(role=role, model=model, provider=provider)


DB_PATH = PROJECT_ROOT / os.getenv("DB_PATH", "data/botshield.db")
SEEDS_PATH = PROJECT_ROOT / "botshield" / "attacks" / "seeds.yaml"

QUICK_SCAN_RUNS = _int_setting("QUICK_SCAN_RUNS", 12)
MAX_TURNS = _int_setting("MAX_TURNS", 4)
MAX_RETRIES = _int_setting("MAX_RETRIES", 5)
