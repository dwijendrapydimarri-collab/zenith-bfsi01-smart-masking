"""Stdlib-only resilience safeguards and Prometheus telemetry registry."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import math
import threading
import time
from typing import Final, Literal

CircuitState = Literal["CLOSED", "HALF_OPEN", "OPEN"]
CIRCUIT_STATE_CODE: Final[dict[CircuitState, int]] = {
    "CLOSED": 0,
    "HALF_OPEN": 1,
    "OPEN": 2,
}


@dataclass
class _TokenBucket:
    tokens: float
    last_refill: float


@dataclass
class _CircuitEntry:
    state: CircuitState = "CLOSED"
    consecutive_failures: int = 0
    opened_at: float | None = None
    half_open_probe_in_flight: bool = False


@dataclass
class _BulkheadEntry:
    semaphore: threading.BoundedSemaphore
    active: int = 0
    rejected: int = 0


class TokenBucketRateLimiter:
    """Thread-safe token-bucket rate limiter keyed by (jwt_sub, role)."""

    def __init__(
        self,
        rps: float = 30.0,
        burst: int = 60,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            isinstance(rps, bool)
            or not isinstance(rps, (int, float))
            or rps <= 0.0
            or not math.isfinite(rps)
        ):
            raise ValueError("rps must be a finite positive number")
        if type(burst) is not int or burst < 1:
            raise ValueError("burst must be a positive integer >= 1")

        self._rps: float = float(rps)
        self._burst: int = burst
        self._clock: Callable[[], float] = clock
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], _TokenBucket] = {}

    def allow(self, sub: str, role: str) -> tuple[bool, float]:
        """Attempt to consume 1 token; return (allowed, retry_after_seconds)."""
        key = (sub, role)
        with self._lock:
            now = self._clock()
            bucket = self._buckets.get(key)
            if bucket is None:
                tokens = float(self._burst)
            else:
                elapsed = max(0.0, now - bucket.last_refill)
                tokens = min(float(self._burst), bucket.tokens + elapsed * self._rps)

            if tokens >= 1.0:
                self._buckets[key] = _TokenBucket(tokens=tokens - 1.0, last_refill=now)
                return (True, 0.0)

            self._buckets[key] = _TokenBucket(tokens=tokens, last_refill=now)
            retry_after = max(0.0, (1.0 - tokens) / self._rps)
            return (False, retry_after)

    def snapshot(self) -> dict[str, float | int]:
        """Return JSON-safe rate limiter configuration and bucket count."""
        with self._lock:
            return {
                "rps": self._rps,
                "burst": self._burst,
                "active_buckets": len(self._buckets),
            }


class DialectCircuitBreaker:
    """Per-dialect circuit breaker with single-probe HALF_OPEN recovery."""

    def __init__(
        self,
        failure_threshold: int = 5,
        cooldown_seconds: float = 30.0,
        *,
        dialects: tuple[str, ...] = ("sqlite", "postgres", "mysql"),
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if type(failure_threshold) is not int or failure_threshold < 1:
            raise ValueError("failure_threshold must be an integer >= 1")
        if (
            isinstance(cooldown_seconds, bool)
            or not isinstance(cooldown_seconds, (int, float))
            or cooldown_seconds <= 0.0
            or not math.isfinite(cooldown_seconds)
        ):
            raise ValueError("cooldown_seconds must be a finite positive number")

        self._failure_threshold: int = failure_threshold
        self._cooldown_seconds: float = float(cooldown_seconds)
        self._clock: Callable[[], float] = clock
        self._lock = threading.Lock()
        self._entries: dict[str, _CircuitEntry] = {
            dialect: _CircuitEntry() for dialect in dialects
        }

    def _get_or_create_locked(self, dialect: str) -> _CircuitEntry:
        entry = self._entries.get(dialect)
        if entry is None:
            entry = _CircuitEntry()
            self._entries[dialect] = entry
        return entry

    def _refresh_state_locked(self, entry: _CircuitEntry, now: float) -> None:
        if (
            entry.state == "OPEN"
            and entry.opened_at is not None
            and (now - entry.opened_at) >= self._cooldown_seconds
        ):
            entry.state = "HALF_OPEN"
            entry.half_open_probe_in_flight = False

    def before_call(self, dialect: str) -> bool:
        """Return True if a call to the dialect may proceed, False to fail fast."""
        with self._lock:
            now = self._clock()
            entry = self._get_or_create_locked(dialect)
            self._refresh_state_locked(entry, now)
            if entry.state == "CLOSED":
                return True
            if entry.state == "OPEN":
                return False
            if not entry.half_open_probe_in_flight:
                entry.half_open_probe_in_flight = True
                return True
            return False

    def record_success(self, dialect: str) -> None:
        """Record a successful dialect execution and close the breaker."""
        with self._lock:
            entry = self._get_or_create_locked(dialect)
            entry.state = "CLOSED"
            entry.consecutive_failures = 0
            entry.opened_at = None
            entry.half_open_probe_in_flight = False

    def record_failure(self, dialect: str) -> None:
        """Record a dialect execution failure and open the breaker if threshold is met."""
        with self._lock:
            now = self._clock()
            entry = self._get_or_create_locked(dialect)
            entry.consecutive_failures += 1
            entry.half_open_probe_in_flight = False
            if (
                entry.state == "HALF_OPEN"
                or entry.consecutive_failures >= self._failure_threshold
            ):
                entry.state = "OPEN"
                entry.opened_at = now

    def get_state(self, dialect: str) -> CircuitState:
        """Return the current effective state for the given dialect."""
        with self._lock:
            now = self._clock()
            entry = self._get_or_create_locked(dialect)
            self._refresh_state_locked(entry, now)
            return entry.state

    def get_state_code(self, dialect: str) -> int:
        """Return the numeric Prometheus gauge code for the given dialect state."""
        return CIRCUIT_STATE_CODE[self.get_state(dialect)]

    def snapshot(self) -> dict[str, dict[str, object]]:
        """Return JSON-safe per-dialect circuit breaker state snapshot."""
        with self._lock:
            now = self._clock()
            result: dict[str, dict[str, object]] = {}
            for dialect in sorted(self._entries):
                entry = self._entries[dialect]
                self._refresh_state_locked(entry, now)
                result[dialect] = {
                    "state": entry.state,
                    "state_code": CIRCUIT_STATE_CODE[entry.state],
                    "consecutive_failures": entry.consecutive_failures,
                    "half_open_probe_in_flight": entry.half_open_probe_in_flight,
                }
            return result


class BulkheadManager:
    """Thread-safe non-blocking concurrency bulkhead per (dialect, role)."""

    def __init__(self, max_concurrency: int = 16) -> None:
        if type(max_concurrency) is not int or max_concurrency < 1:
            raise ValueError("max_concurrency must be an integer >= 1")
        self._max_concurrency: int = max_concurrency
        self._lock = threading.Lock()
        self._slots: dict[tuple[str, str], _BulkheadEntry] = {}

    def acquire(self, dialect: str, role: str) -> bool:
        """Attempt non-blocking acquisition of a bulkhead slot for (dialect, role)."""
        key = (dialect, role)
        with self._lock:
            entry = self._slots.get(key)
            if entry is None:
                entry = _BulkheadEntry(
                    semaphore=threading.BoundedSemaphore(self._max_concurrency)
                )
                self._slots[key] = entry
            acquired = entry.semaphore.acquire(blocking=False)
            if acquired:
                entry.active += 1
            else:
                entry.rejected += 1
            return acquired

    def release(self, dialect: str, role: str) -> None:
        """Release a previously acquired bulkhead slot for (dialect, role)."""
        key = (dialect, role)
        with self._lock:
            entry = self._slots.get(key)
            if entry is None:
                raise ValueError(f"Unknown bulkhead slot for {dialect}:{role}")
            entry.semaphore.release()
            entry.active = max(0, entry.active - 1)

    @contextmanager
    def slot(self, dialect: str, role: str) -> Iterator[bool]:
        """Context manager acquiring a slot non-blockingly and releasing on exit."""
        acquired = self.acquire(dialect, role)
        try:
            yield acquired
        finally:
            if acquired:
                self.release(dialect, role)

    def snapshot(self) -> dict[str, dict[str, int]]:
        """Return JSON-safe bulkhead utilization keyed by 'dialect:role'."""
        with self._lock:
            return {
                f"{dialect}:{role}": {
                    "max_concurrency": self._max_concurrency,
                    "active": entry.active,
                    "rejected": entry.rejected,
                }
                for (dialect, role), entry in sorted(self._slots.items())
            }


class MetricsRegistry:
    """Thread-safe in-memory telemetry registry with Prometheus 0.0.4 exposition."""

    def __init__(
        self,
        max_latency_samples: int = 1024,
        dialects: tuple[str, ...] = ("sqlite", "postgres", "mysql"),
    ) -> None:
        if type(max_latency_samples) is not int or max_latency_samples < 1:
            raise ValueError("max_latency_samples must be an integer >= 1")
        self._lock = threading.Lock()
        self._queries: dict[tuple[str, str, str], int] = {}
        self._blocked: dict[tuple[str, str, str], int] = {}
        self._rate_limited: dict[str, int] = {}
        self._cb_states: dict[str, int] = {dialect: 0 for dialect in dialects}
        self._latencies: deque[float] = deque(maxlen=max_latency_samples)

    def record_query(
        self,
        role: str,
        dialect: str,
        status: str,
        latency_ms: float,
    ) -> None:
        """Record a query completion/outcome and bounded latency sample."""
        with self._lock:
            key = (role, dialect, status)
            self._queries[key] = self._queries.get(key, 0) + 1
            if (
                not isinstance(latency_ms, bool)
                and isinstance(latency_ms, (int, float))
                and math.isfinite(latency_ms)
            ):
                self._latencies.append(max(0.0, float(latency_ms)))

    def record_blocked(self, role: str, dialect: str, reason: str) -> None:
        """Record a blocked query event labeled by role, dialect, and reason."""
        with self._lock:
            key = (role, dialect, reason)
            self._blocked[key] = self._blocked.get(key, 0) + 1

    def record_rate_limited(self, role: str) -> None:
        """Record a rate-limited request for the given role."""
        with self._lock:
            self._rate_limited[role] = self._rate_limited.get(role, 0) + 1

    def set_circuit_breaker_state(self, dialect: str, state_str: str) -> None:
        """Update circuit breaker gauge state from 'CLOSED' | 'HALF_OPEN' | 'OPEN'."""
        if state_str not in CIRCUIT_STATE_CODE:
            raise ValueError(f"Unsupported circuit breaker state: {state_str!r}")
        code = CIRCUIT_STATE_CODE[state_str]  # type: ignore[index]
        with self._lock:
            self._cb_states[dialect] = code

    @staticmethod
    def _escape_label(value: str) -> str:
        return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

    def _compute_latency_stats_locked(self) -> tuple[float, float, int]:
        count = len(self._latencies)
        if count == 0:
            return (0.0, 0.0, 0)
        ordered = sorted(self._latencies)
        avg = sum(ordered) / count
        p95_index = max(0, math.ceil(0.95 * count) - 1)
        p95 = ordered[p95_index]
        return (avg, p95, count)

    def render_prometheus(self) -> str:
        """Render all telemetry metrics in Prometheus 0.0.4 text exposition format."""
        with self._lock:
            queries_items = sorted(self._queries.items())
            blocked_items = sorted(self._blocked.items())
            rate_limited_items = sorted(self._rate_limited.items())
            cb_items = sorted(self._cb_states.items())
            avg_ms, p95_ms, _ = self._compute_latency_stats_locked()

        lines: list[str] = [
            "# HELP zenith_queries_total Total queries handled by the BFSI SQL proxy.",
            "# TYPE zenith_queries_total counter",
        ]
        for (role, dialect, status), count in queries_items:
            lines.append(
                "zenith_queries_total"
                f'{{role="{self._escape_label(role)}",'
                f'dialect="{self._escape_label(dialect)}",'
                f'status="{self._escape_label(status)}"}} {count}'
            )

        lines.extend(
            [
                "# HELP zenith_blocked_total Total queries blocked by guard or policy checks.",
                "# TYPE zenith_blocked_total counter",
            ]
        )
        for (role, dialect, reason), count in blocked_items:
            lines.append(
                "zenith_blocked_total"
                f'{{role="{self._escape_label(role)}",'
                f'dialect="{self._escape_label(dialect)}",'
                f'reason="{self._escape_label(reason)}"}} {count}'
            )

        lines.extend(
            [
                "# HELP zenith_rate_limited_total Total requests rejected with HTTP 429.",
                "# TYPE zenith_rate_limited_total counter",
            ]
        )
        for role, count in rate_limited_items:
            lines.append(
                f'zenith_rate_limited_total{{role="{self._escape_label(role)}"}} {count}'
            )

        lines.extend(
            [
                "# HELP zenith_circuit_breaker_state Circuit breaker state per dialect (0=CLOSED, 1=HALF_OPEN, 2=OPEN).",
                "# TYPE zenith_circuit_breaker_state gauge",
            ]
        )
        for dialect, code in cb_items:
            lines.append(
                f'zenith_circuit_breaker_state{{dialect="{self._escape_label(dialect)}"}} {code}'
            )

        lines.extend(
            [
                "# HELP zenith_query_latency_ms_avg Rolling average query latency in milliseconds.",
                "# TYPE zenith_query_latency_ms_avg gauge",
                f"zenith_query_latency_ms_avg {avg_ms:.6f}",
                "# HELP zenith_query_latency_ms_p95 Rolling 95th-percentile query latency in milliseconds.",
                "# TYPE zenith_query_latency_ms_p95 gauge",
                f"zenith_query_latency_ms_p95 {p95_ms:.6f}",
            ]
        )
        return "\n".join(lines) + "\n"

    def snapshot(self) -> dict[str, object]:
        """Return a JSON-safe structured snapshot matching MetricsSnapshot."""
        with self._lock:
            avg_ms, p95_ms, sample_count = self._compute_latency_stats_locked()
            return {
                "queries_total": sum(self._queries.values()),
                "queries_by_label": {
                    f"{role}:{dialect}:{status}": count
                    for (role, dialect, status), count in sorted(self._queries.items())
                },
                "blocked_total": sum(self._blocked.values()),
                "blocked_by_label": {
                    f"{role}:{dialect}:{reason}": count
                    for (role, dialect, reason), count in sorted(self._blocked.items())
                },
                "rate_limited_total": sum(self._rate_limited.values()),
                "rate_limited_by_role": dict(sorted(self._rate_limited.items())),
                "circuit_breaker_state": dict(sorted(self._cb_states.items())),
                "query_latency_ms_avg": avg_ms,
                "query_latency_ms_p95": p95_ms,
                "latency_sample_count": sample_count,
            }
