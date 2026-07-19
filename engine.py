import asyncio
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import List, Tuple, Dict, Callable, Optional, Any
from utils import debug_log, debug_log_error


class AttackEvent(Enum):
    ATTACK_STARTED = auto()
    CREDENTIAL_FOUND = auto()
    CREDENTIAL_FAILED = auto()
    PROGRESS = auto()
    ATTACK_FINISHED = auto()
    ATTACK_ERROR = auto()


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


class EventBus:
    def __init__(self):
        self._listeners: Dict[AttackEvent, List[Callable]] = {e: [] for e in AttackEvent}

    def on(self, event: AttackEvent, callback: Callable):
        self._listeners[event].append(callback)

    def emit(self, event: AttackEvent, **kwargs):
        for cb in self._listeners.get(event, []):
            try:
                cb(**kwargs)
            except Exception as e:
                debug_log(f"EventBus listener error [{event.name}]: {e}")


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
        self.store = store
        self.resume_index = resume_index
        self.stats = AttackStats()
        self.results: List[Result] = []
        self.events = EventBus()
        self._lock = asyncio.Lock()
        self._running = True
        self._last_save_time = 0.0

        if progress_callback:
            self.events.on(AttackEvent.PROGRESS, lambda result, stats: progress_callback(result, stats))

    async def _try_single(self, handler: Callable, protocol_name: str, username: str, password: str) -> Result:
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
                debug_log_error(f"[{protocol_name}] {self.host}:{self.port} {username}:{password[:2]}*** -> {e}", e)
                if attempt < self.max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
        return Result(protocol_name, self.host, self.port, username, password, False, last_error, time.monotonic() - t0)

    async def _queue_worker(self, queue: asyncio.Queue, sem: asyncio.Semaphore):
        while self._running:
            try:
                item = await asyncio.wait_for(queue.get(), timeout=2.0)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break

            handler, protocol_name, username, password, cred_index = item

            async with sem:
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
                    self.events.emit(AttackEvent.CREDENTIAL_FOUND, result=result, stats=self.stats)
                elif result.error and not any(kw in result.error.lower() for kw in [
                    "kimlik dogrulama basarisiz", "authentication failed",
                    "invalid", "access denied", "gecersiz",
                ]):
                    self.stats.errors += 1
                    self.events.emit(AttackEvent.ATTACK_ERROR, result=result, stats=self.stats)
                else:
                    self.stats.failures += 1
                    self.events.emit(AttackEvent.CREDENTIAL_FAILED, result=result, stats=self.stats)

                now = time.monotonic()
                if self.store and (now - self._last_save_time) > 2.0:
                    for pn in self.protocol_handlers:
                        self.store.save_resume_index(self.host, pn, cred_index + 1, len(self.credentials))
                    self._last_save_time = now

                self.events.emit(AttackEvent.PROGRESS, result=result, stats=self.stats)

            queue.task_done()

    async def run(self) -> List[Result]:
        self.stats.start_time = time.monotonic()
        self._running = True

        queue = asyncio.Queue()
        skipped = 0
        proto_count = len(self.protocol_handlers)
        total_items = 0

        for idx, (username, password) in enumerate(self.credentials):
            if idx < self.resume_index:
                skipped += 1
                continue
            for protocol_name, handler in self.protocol_handlers.items():
                await queue.put((handler, protocol_name, username, password, idx))
                total_items += 1

        total_skipped = skipped * proto_count
        self.stats.total = total_items + total_skipped
        self.stats.attempts = total_skipped

        self.events.emit(AttackEvent.ATTACK_STARTED, host=self.host, port=self.port, total=self.stats.total)

        sem = asyncio.Semaphore(self.concurrency)
        workers = [asyncio.create_task(self._queue_worker(queue, sem)) for _ in range(self.concurrency)]

        await queue.join()
        self._running = False

        for w in workers:
            w.cancel()
        await asyncio.gather(*workers, return_exceptions=True)

        self.events.emit(AttackEvent.ATTACK_FINISHED, results=self.results, stats=self.stats)
        return self.results

    def cancel(self):
        self._running = False
