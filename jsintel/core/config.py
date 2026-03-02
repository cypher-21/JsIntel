"""Global configuration and settings for JSIntel."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _default_data_dir() -> Path:
    """Return the default data directory (~/.jsintel/)."""
    return Path(os.environ.get("JSINTEL_DATA_DIR", Path.home() / ".jsintel"))


@dataclass
class Settings:
    """JSIntel global settings.

    All settings can be overridden via ``JSINTEL_*`` environment variables.
    """

    # Storage
    data_dir: Path = field(default_factory=_default_data_dir)

    # Network
    concurrency: int = 10
    timeout: int = 30
    max_file_size: int = 10 * 1024 * 1024  # 10 MB
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )

    # Analysis
    entropy_threshold: float = 4.5
    min_risk_display: int = 1  # minimum risk score to display (1-10)

    # Dashboard
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 8337

    def __post_init__(self) -> None:
        # Apply environment overrides
        prefix = "JSINTEL_"
        for env_key, env_val in os.environ.items():
            if not env_key.startswith(prefix):
                continue
            attr = env_key[len(prefix):].lower()
            if hasattr(self, attr):
                current = getattr(self, attr)
                if isinstance(current, int):
                    setattr(self, attr, int(env_val))
                elif isinstance(current, float):
                    setattr(self, attr, float(env_val))
                elif isinstance(current, Path):
                    setattr(self, attr, Path(env_val))
                else:
                    setattr(self, attr, env_val)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "jsintel.db"

    @property
    def js_cache_dir(self) -> Path:
        return self.data_dir / "js_cache"

    def ensure_dirs(self) -> None:
        """Create required directories."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.js_cache_dir.mkdir(parents=True, exist_ok=True)


# Singleton settings instance
settings = Settings()
