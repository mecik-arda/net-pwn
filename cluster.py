import asyncio
import json
import sys
import time
import uuid
import hashlib
from typing import Optional


class MasterNode:
    def __init__(self, host: str = "0.0.0.0", port: int = 9000):
        self.host = host
        self.port = port
        self.workers = {}
        self.pending_work = []
        self.results = []
        self._next_work_id = 0

    def load_credentials(self, credentials: list):
        self.pending_work = list(credentials)

    async def start(self):
        server = await asyncio.start_server(self._handle_worker, self.host, self.port)
        print(f"[MASTER] {self.host}:{self.port} uzerinde dinleniyor...")
        async with server:
            await server.serve_forever()

    async def _handle_worker(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        worker_id = str(uuid.uuid4())[:8]
        self.workers[worker_id] = {"reader": reader, "writer": writer, "busy": False}
        addr = writer.get_extra_info("peername")
        print(f"[MASTER] Worker baglandi: {worker_id} ({addr})")
        try:
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=300)
                if not line:
                    break
                msg = json.loads(line.decode().strip())
                await self._process_message(worker_id, msg, writer)
        except (asyncio.TimeoutError, ConnectionResetError, ConnectionError):
            pass
        finally:
            self.workers.pop(worker_id, None)
            print(f"[MASTER] Worker ayrildi: {worker_id}")

    async def _process_message(self, worker_id: str, msg: dict, writer: asyncio.StreamWriter):
        msg_type = msg.get("type")
        if msg_type == "ready":
            if self.pending_work:
                chunk = self.pending_work[:100]
                self.pending_work = self.pending_work[100:]
                resp = json.dumps({"type": "work", "credentials": chunk}) + "\n"
                writer.write(resp.encode())
                await writer.drain()
            else:
                resp = json.dumps({"type": "done"}) + "\n"
                writer.write(resp.encode())
                await writer.drain()
        elif msg_type == "result":
            self.results.append(msg.get("data"))
            print(f"[MASTER] Sonuc: {msg.get('data')}")
        elif msg_type == "stats":
            pass


class WorkerNode:
    def __init__(self, master_host: str, master_port: int = 9000):
        self.master_host = master_host
        self.master_port = master_port
        self.protocol_handlers = {}
        self.client_id = hashlib.md5(str(uuid.uuid4()).encode()).hexdigest()[:8]

    async def connect_and_work(self, host: str, port: int, timeout: float = 10.0):
        reader, writer = await asyncio.open_connection(self.master_host, self.master_port)
        print(f"[WORKER {self.client_id}] Master'a baglandi: {self.master_host}:{self.master_port}")

        ready_msg = json.dumps({"type": "ready", "client_id": self.client_id}) + "\n"
        writer.write(ready_msg.encode())
        await writer.drain()

        while True:
            line = await reader.readline()
            if not line:
                break
            msg = json.loads(line.decode().strip())
            msg_type = msg.get("type")

            if msg_type == "work":
                creds = msg.get("credentials", [])
                print(f"[WORKER {self.client_id}] {len(creds)} kimlik alindi")
                for cred in creds:
                    username, password = cred
                    for proto_name, handler in self.protocol_handlers.items():
                        try:
                            success, info = await handler(host, port, username, password, timeout)
                            if success:
                                result = json.dumps({
                                    "type": "result",
                                    "data": {"protocol": proto_name, "host": host, "port": port,
                                             "username": username, "password": password, "success": True}
                                }) + "\n"
                                writer.write(result.encode())
                                await writer.drain()
                                print(f"[WORKER {self.client_id}] BULUNDU: {username}:{password}")
                        except Exception:
                            pass
                ready_msg = json.dumps({"type": "ready", "client_id": self.client_id}) + "\n"
                writer.write(ready_msg.encode())
                await writer.drain()

            elif msg_type == "done":
                print(f"[WORKER {self.client_id}] Is tamamlandi.")
                break

        writer.close()
        await writer.wait_closed()
