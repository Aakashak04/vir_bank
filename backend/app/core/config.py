from __future__ import annotations

import os
from pathlib import Path
from dataclasses import dataclass
from datetime import datetime, timezone


DEFAULT_DATA_DIR = Path(os.getenv("DEFENDER_DATA_DIR", "/app/data"))
DEFAULT_DATABASE_PATH = Path(
    os.getenv("DEFENDER_DATABASE_PATH", DEFAULT_DATA_DIR / "defender.db")
)
DEFAULT_DATABASE_URL = os.getenv(
    "DEFENDER_DATABASE_URL", f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}"
)


@dataclass(frozen=True)
class Settings:
    host: str = os.getenv("DEFENDER_HOST", "0.0.0.0")
    port: int = int(os.getenv("DEFENDER_PORT", "9000"))
    redis_url: str = os.getenv("REDIS_URL", "redis://redis:6379/0")
    version: str = os.getenv("DEFENDER_VERSION", "0.1.0")
    build_timestamp: str = os.getenv(
        "DEFENDER_BUILD_TIMESTAMP",
        datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    log_level: str = os.getenv("DEFENDER_LOG_LEVEL", "INFO")
    data_dir: Path = DEFAULT_DATA_DIR
    database_path: Path = DEFAULT_DATABASE_PATH
    database_url: str = DEFAULT_DATABASE_URL
    # Auth Guard settings
    login_fails_window: int = int(os.getenv("LOGIN_FAILS_WINDOW", "600"))  # seconds
    login_max_fails: int = int(os.getenv("LOGIN_MAX_FAILS", "5"))
    # Anomaly Detector settings
    anomaly_window_minutes: int = int(os.getenv("ANOMALY_WINDOW_MINUTES", "60"))
    train_sample_size: int = int(os.getenv("TRAIN_SAMPLE_SIZE", "10000"))
    # Alert integrations
    slack_webhook_url: str | None = os.getenv("SLACK_WEBHOOK_URL")
    email_enabled: bool = os.getenv("EMAIL_ENABLED", "false").lower() == "true"
    siem_webhook_url: str | None = os.getenv("SIEM_WEBHOOK_URL")

    def ensure_data_dir(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_data_dir()


