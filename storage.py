import sqlite3
import json
import time
from pathlib import Path
from typing import List, Optional, Dict


class ResultRepository:
    def save_result(self, protocol: str, host: str, port: int, username: str, password: str, elapsed: float = 0):
        raise NotImplementedError

    def save_scan(self, host: str, open_ports: list):
        raise NotImplementedError

    def get_results(self, host: Optional[str] = None) -> List[Dict]:
        raise NotImplementedError

    def get_scans(self, host: Optional[str] = None) -> List[Dict]:
        raise NotImplementedError

    def get_scanned_hosts(self) -> list:
        raise NotImplementedError

    def save_state(self, key: str, value: str):
        raise NotImplementedError

    def get_state(self, key: str) -> Optional[str]:
        raise NotImplementedError

    def save_resume_index(self, host: str, protocol: str, index: int, total: int):
        raise NotImplementedError

    def get_resume_index(self, host: str, protocol: str) -> Optional[int]:
        raise NotImplementedError

    def clear_resume(self, host: str, protocol: str):
        raise NotImplementedError

    def close(self):
        raise NotImplementedError


class ResultStore(ResultRepository):
    def __init__(self, db_path: str = "netw_pwn_results.db"):
        self.db_path = Path(db_path)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._create_tables()

    def _create_tables(self):
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                protocol TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                elapsed REAL DEFAULT 0,
                found_at TEXT DEFAULT (datetime('now', 'localtime'))
            )
        """)
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT DEFAULT (datetime('now', 'localtime'))
            )
        """)
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                service TEXT DEFAULT '',
                scanned_at TEXT DEFAULT (datetime('now', 'localtime'))
            )
        """)
        self._conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_host ON scans(host)
        """)
        self._conn.commit()

    def save_result(self, protocol: str, host: str, port: int, username: str, password: str, elapsed: float = 0):
        self._conn.execute(
            "INSERT OR REPLACE INTO results (protocol, host, port, username, password, elapsed) VALUES (?, ?, ?, ?, ?, ?)",
            (protocol, host, port, username, password, elapsed),
        )
        self._conn.execute(
            "UPDATE state SET value = ?, updated_at = datetime('now', 'localtime') WHERE key = 'last_found'",
            (json.dumps({"protocol": protocol, "host": host, "port": port, "username": username, "password": password}),),
        )
        self._conn.commit()

    def get_results(self, host: Optional[str] = None) -> List[Dict]:
        if host:
            rows = self._conn.execute(
                "SELECT protocol, host, port, username, password, elapsed, found_at FROM results WHERE host = ? ORDER BY id",
                (host,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT protocol, host, port, username, password, elapsed, found_at FROM results ORDER BY id"
            ).fetchall()
        return [
            {"protocol": r[0], "host": r[1], "port": r[2], "username": r[3], "password": r[4], "elapsed": r[5], "found_at": r[6]}
            for r in rows
        ]

    def save_state(self, key: str, value: str):
        self._conn.execute(
            "INSERT OR REPLACE INTO state (key, value, updated_at) VALUES (?, ?, datetime('now', 'localtime'))",
            (key, value),
        )
        self._conn.commit()

    def get_state(self, key: str) -> Optional[str]:
        row = self._conn.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def get_state_int(self, key: str) -> Optional[int]:
        val = self.get_state(key)
        return int(val) if val is not None else None

    def save_resume_index(self, host: str, protocol: str, index: int, total: int):
        self.save_state(f"resume_{host}_{protocol}", json.dumps({"index": index, "total": total}))

    def get_resume_index(self, host: str, protocol: str) -> Optional[int]:
        val = self.get_state(f"resume_{host}_{protocol}")
        if val:
            data = json.loads(val)
            return data.get("index")
        return None

    def clear_resume(self, host: str, protocol: str):
        self._conn.execute("DELETE FROM state WHERE key = ?", (f"resume_{host}_{protocol}",))
        self._conn.commit()

    def save_scan(self, host: str, open_ports: list):
        self._conn.execute("DELETE FROM scans WHERE host = ?", (host,))
        for port, service in open_ports:
            self._conn.execute(
                "INSERT INTO scans (host, port, service) VALUES (?, ?, ?)",
                (host, port, service),
            )
        self._conn.commit()

    def get_scans(self, host: Optional[str] = None) -> List[Dict]:
        if host:
            rows = self._conn.execute(
                "SELECT host, port, service, scanned_at FROM scans WHERE host = ? ORDER BY port",
                (host,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT host, port, service, scanned_at FROM scans ORDER BY scanned_at DESC"
            ).fetchall()
        return [{"host": r[0], "port": r[1], "service": r[2], "scanned_at": r[3]} for r in rows]

    def get_scanned_hosts(self) -> list:
        rows = self._conn.execute(
            "SELECT DISTINCT host, MAX(scanned_at) FROM scans GROUP BY host ORDER BY MAX(scanned_at) DESC"
        ).fetchall()
        return [{"host": r[0], "last_scanned": r[1]} for r in rows]

    def close(self):
        self._conn.close()
