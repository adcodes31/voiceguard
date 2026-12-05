"""Bounded in-memory and Redis-compatible job queue implementations."""

from __future__ import annotations

import queue
from typing import Any

from src.core.config import Settings
from src.core.exceptions import QueueBackpressureError


class InMemoryJobQueue:
    """Thread-safe bounded queue enforcing backpressure when saturated."""

    def __init__(self, max_size: int = 10_000) -> None:
        self._max_size = max(1, max_size)
        self._queue: queue.Queue[str] = queue.Queue(maxsize=self._max_size)

    def enqueue(self, job_id: str, timeout: float = 0.25) -> None:
        try:
            self._queue.put(job_id, block=True, timeout=timeout)
        except queue.Full as exc:
            raise QueueBackpressureError(
                "Audit processing queue is at capacity; retry shortly.",
                details={"queue_capacity": self._max_size, "queue_depth": self._queue.qsize()},
            ) from exc

    def dequeue(self, timeout: float = 0.25) -> str | None:
        try:
            return self._queue.get(block=True, timeout=timeout)
        except queue.Empty:
            return None

    def size(self) -> int:
        return self._queue.qsize()

    def capacity(self) -> int:
        return self._max_size


class RedisJobQueue:
    """Redis-backed bounded queue adapter using atomic Lua LPUSH + BRPOP."""

    _LUA_BOUNDED_LPUSH = (
        "local cur = redis.call('LLEN', KEYS[1])\n"
        "if cur >= tonumber(ARGV[1]) then\n"
        "  return -1\n"
        "end\n"
        "return redis.call('LPUSH', KEYS[1], ARGV[2])\n"
    )

    def __init__(
        self,
        redis_url: str,
        max_size: int = 10_000,
        key: str = "voiceguard:audit_jobs",
        client: Any = None,
    ) -> None:
        if client is not None:
            self._client = client
        else:
            import redis

            self._client = redis.Redis.from_url(redis_url, decode_responses=True)
        self._max_size = max(1, max_size)
        self._key = key
        self._push_script = self._client.register_script(self._LUA_BOUNDED_LPUSH)

    def enqueue(self, job_id: str, timeout: float = 0.25) -> None:
        result = int(self._push_script(keys=[self._key], args=[self._max_size, job_id]))
        if result == -1:
            raise QueueBackpressureError(
                "Redis audit queue is at capacity.",
                details={"queue_capacity": self._max_size, "queue_depth": self._max_size},
            )

    def dequeue(self, timeout: float = 0.25) -> str | None:
        wait_sec = max(1, int(round(timeout)))
        res = self._client.brpop(self._key, timeout=wait_sec)
        if not res:
            return None
        return str(res[1])

    def size(self) -> int:
        return int(self._client.llen(self._key))

    def capacity(self) -> int:
        return self._max_size


def build_job_queue(settings: Settings) -> InMemoryJobQueue | RedisJobQueue:
    if settings.queue_backend.strip().lower() == "redis":
        return RedisJobQueue(redis_url=settings.redis_url, max_size=settings.queue_max_size)
    return InMemoryJobQueue(max_size=settings.queue_max_size)
