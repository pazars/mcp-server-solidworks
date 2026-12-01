"""SolidWorks MCP worker: serves server.py over an outbound WebSocket to the relay.

Starts server.py as a stdio subprocess and passes MCP messages between it and the
relay unchanged. The connection is opened from this machine, so no inbound port is
needed. Reconnects with backoff; the subprocess survives reconnects.

Run:
  set SOLIDWORKS_GW_TOKEN=<gateway token>          (not needed against a local relay)
  python ws_worker.py --url wss://<gw>/solidworks-mcp/ws
  python ws_worker.py --url ws://127.0.0.1:8765/ws --dev-user <name>   (local relay)
"""

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path

import websockets

SERVER = Path(__file__).with_name("server.py")
MAX_MSG = 16 * 1024 * 1024

log = logging.getLogger("ws_worker")


def summary(raw: str) -> str:
    try:
        m = json.loads(raw)
    except json.JSONDecodeError:
        return raw[:200]
    kind = m.get("method") or ("error" if "error" in m else "result")
    name = (m.get("params") or {}).get("name") if m.get("method") == "tools/call" else None
    return f"{kind}{' ' + name if name else ''} id={m.get('id')}"


class Worker:
    def __init__(self, url: str, headers: dict):
        self.url = url
        self.headers = headers
        self.ws = None
        self.proc = None

    async def start_server(self):
        self.proc = await asyncio.create_subprocess_exec(
            sys.executable, str(SERVER),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            limit=MAX_MSG, cwd=str(SERVER.parent))
        log.info("started server.py (pid %s)", self.proc.pid)

    async def pump_stdout(self):
        while line := await self.proc.stdout.readline():
            raw = line.decode("utf-8").strip()
            if not raw:
                continue
            log.info("-> %s", summary(raw))
            log.debug("-> %s", raw[:2000])
            if self.ws is None:
                log.warning("not connected, dropped: %s", summary(raw))
                continue
            try:
                await self.ws.send(raw)
            except websockets.ConnectionClosed:
                log.warning("connection closed, dropped: %s", summary(raw))
        log.error("server.py exited with code %s", await self.proc.wait())

    async def connect_loop(self):
        backoff = 1
        while True:
            try:
                async with websockets.connect(self.url, additional_headers=self.headers,
                                              max_size=MAX_MSG, ping_interval=30,
                                              ping_timeout=30) as ws:
                    self.ws = ws
                    backoff = 1
                    log.info("connected to %s", self.url)
                    async for raw in ws:
                        log.info("<- %s", summary(raw))
                        log.debug("<- %s", raw[:2000])
                        self.proc.stdin.write(raw.encode("utf-8") + b"\n")
                        await self.proc.stdin.drain()
            except (OSError, websockets.WebSocketException) as e:
                log.warning("connection failed or lost: %s", e)
            finally:
                self.ws = None
            log.info("reconnecting in %ss", backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30)

    async def run(self):
        await self.start_server()
        pump = asyncio.create_task(self.pump_stdout())
        conn = asyncio.create_task(self.connect_loop())
        await asyncio.wait({pump, conn}, return_when=asyncio.FIRST_COMPLETED)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--dev-user", help="send X-Consumer-Username directly (local relay only)")
    ap.add_argument("-v", "--verbose", action="store_true", help="log full message bodies")
    args = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("websockets").setLevel(logging.INFO)

    headers = {}
    if token := os.environ.get("SOLIDWORKS_GW_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    if args.dev_user:
        headers["X-Consumer-Username"] = args.dev_user
    asyncio.run(Worker(args.url, headers).run())


if __name__ == "__main__":
    main()
