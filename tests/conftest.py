"""Shared deterministic pytest fixtures for VoiceGuard test suites."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.api.app import create_app
from src.core.config import Settings


@pytest.fixture()
def temp_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "test_voiceguard.db"
    return Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        worker_count=4,
        queue_max_size=500,
        job_lease_seconds=5,
        job_max_retries=2,
        seed_on_startup=False,
    )


@pytest.fixture()
def client(temp_settings: Settings) -> Generator[TestClient, None, None]:
    app = create_app(temp_settings)
    with TestClient(app) as c:
        yield c
