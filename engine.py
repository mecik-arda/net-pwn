import asyncio
import time
from dataclasses import dataclass, field
from typing import List, Tuple, Dict, Callable, Optional, Any
from utils import debug_log, debug_log_error


@dataclass
class Result:
    protocol: str
    host: str
    port: int
    username: str
    password: str
    success: bool
    error: str = ""
    elapsed: float = 0.0


@dataclass
class AttackStats:
    total: int = 0
    attempts: int = 0
    successes: int = 0
    failures: int = 0
    errors: int = 0
    start_time: float = 0.0

    @property
    def elapsed(self) -> float:
        if self.start_time == 0.0:
            return 0.0
        return time.monotonic() - self.start_time

    @property
    def remaining(self) -> int:
        return self.total - self.attempts

    @property
    def rate(self) -> float:
        if self.elapsed < 0.01:
            return 0.0
        return self.attempts / self.elapsed

    @property
    def eta(self) -> float:
        if self.rate < 0.01:
            return float("inf")
        return self.remaining / self.rate

    @property
    def progress_pct(self) -> float:
        if self.total == 0:
            return 0.0
        return (self.attempts / self.total) * 100.0


class BruteEngine:
    def __init__(
        self,
        host: str,
        port: int,
        credentials: List[Tuple[str, str]],
        protocol_handlers: Dict[str, Callable],
        concurrency: int = 50,
        timeout: float = 10.0,
        max_retries: int = 2,
        rate_limit: float = 0.0,
        progress_callback: Optional[Callable] = None,
        store: Optional[Any] = None,
        resume_index: int = 0,
    ):
        self.host = host
        self.port = port
        self.credentials = credentials
        self.protocol_handlers = protocol_handlers
        self.concurrency = concurrency
        self.timeout = timeout
        self.max_retries = max_retries
        self.rate_limit = rate_limit
        self.progress_callback = progress_callback
        self.store = store
        self.resume_index = resume_index
        self.semaphore = asyncio.Semaphore(concurrency)
        self.stats = AttackStats()
        self.results: List[Result] = []
        self._lock = asyncio.Lock()
        self._running = True
        self._last_save_time = 0.0

    async def _try_single(
        self, handler: Callable, protocol_name: str, username: str, password: str
    ) -> Result:
        t0 = time.monotonic()
        last_error = ""
        for attempt in range(self.max_retries + 1):
            if not self._running:
                return Result(protocol_name, self.host, self.port, username, password, False, "Iptal edildi", time.monotonic() - t0)
            try:
                success, msg = await handler(self.host, self.port, username, password, self.timeout)
                elapsed = time.monotonic() - t0
                return Result(protocol_name, self.host, self.port, username, password, success, msg, elapsed)
            except asyncio.CancelledError:
                return Result(protocol_name, self.host, self.port, username, password, False, "Iptal edildi", time.monotonic() - t0)
            except Exception as e:
                last_error = str(e)
                debug_log_error(f"[{protocol_name}] {host}:{port} {username}:{password} -> {e}", e)
                if attempt < self.max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
        return Result(protocol_name, self.host, self.port, username, password, False, last_error, time.monotonic() - t0)

    async def _worker(self, handler: Callable, protocol_name: str, username: str, password: str, cred_index: int):
        async with self.semaphore:
            if self.rate_limit > 0:
                await asyncio.sleep(self.rate_limit)
            result = await self._try_single(handler, protocol_name, username, password)
            async with self._lock:
                self.results.append(result)
                self.stats.attempts += 1
                if result.success:
                    self.stats.successes += 1
                    if self.store:
                        self.store.save_result(protocol_name, self.host, self.port, username, password, result.elapsed)
                elif result.error and not any(kw in result.error.lower() for kw in [
                    "kimlik dogrulama basarisiz", "authentication failed",
                    "invalid", "access denied", "gecersiz",
                ]):
                    self.stats.errors += 1
                else:
                    self.stats.failures += 1
                now = time.monotonic()
                if self.store and (now - self._last_save_time) > 2.0:
                    for pn in self.protocol_handlers:
                        self.store.save_resume_index(self.host, pn, cred_index + 1, len(self.credentials))
                    self._last_save_time = now
                if self.progress_callback:
                    try:
                        self.progress_callback(result, self.stats)
                    except Exception:
                        pass

    async def run(self) -> List[Result]:
        self.stats.start_time = time.monotonic()
        self._running = True
        tasks = []
        skipped = 0
        proto_count = len(self.protocol_handlers)
        for idx, (username, password) in enumerate(self.credentials):
            if idx < self.resume_index:
                skipped += 1
                continue
            for protocol_name, handler in self.protocol_handlers.items():
                task = asyncio.create_task(
                    self._worker(handler, protocol_name, username, password, idx)
                )
                tasks.append(task)
        total_skipped = skipped * proto_count
        self.stats.total = len(tasks) + total_skipped
        self.stats.attempts = total_skipped
        try:
            await asyncio.gather(*tasks, return_exceptions=True)
        except asyncio.CancelledError:
            self._running = False
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        self._running = False
        return self.results

    def cancel(self):
        self._running = False
