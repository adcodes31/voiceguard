"""One-command launcher for VoiceGuard API + Worker Pool + UI."""

from __future__ import annotations

import uvicorn

from src.core.config import Settings


def main() -> None:
    settings = Settings.from_env()
    uvicorn.run(
        "src.api.app:app",
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
