"""SolidWorks MCP worker: serves server.py over an outbound WebSocket to the relay.

Starts server.py as a stdio subprocess and passes MCP messages between it and the
relay unchanged. The connection is opened from this machine, so no inbound port is
needed. Reconnects with backoff; the subprocess survives reconnects.

Run (OIDC settings: see sso.py):
  python ws_worker.py login                                  sign in once, in the browser
  python ws_worker.py run --url wss://<gw>/solidworks-mcp/ws
  python ws_worker.py run --url ws://127.0.0.1:8765/ws --dev-user <name>   (local relay, no login)
"""

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

import httpx
import websockets

import sso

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
    def __init__(self, url: str, dev_user: str | None):
        self.url = url
        self.dev_user = dev_user
        self.ws = None
        self.proc = None

    async def headers(self) -> dict:
        if self.dev_user:
            return {"X-Consumer-Username": self.dev_user}
        # A fresh token for every connect: the gateway checks it only at the upgrade.
        return {"Authorization": f"Bearer {await sso.access_token()}"}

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
                async with websockets.connect(self.url, additional_headers=await self.headers(),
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
            except sso.LoginRequired as e:
                log.error("%s; run `ws_worker.py login` again", e)
                return
            except (OSError, websockets.WebSocketException, httpx.HTTPError) as e:
                log.warning("connection failed or lost: %s", e)
            finally:
                self.ws = None
            log.info("reconnecting in %ss", backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30)

    async def run(self) -> int:
        """Runs until server.py exits or a new login is needed; returns the exit code."""
        await self.start_server()
        pump = asyncio.create_task(self.pump_stdout())
        conn = asyncio.create_task(self.connect_loop())
        await asyncio.wait({pump, conn}, return_when=asyncio.FIRST_COMPLETED)
        for task in (pump, conn):
            task.cancel()
        if self.proc.returncode is None:
            self.proc.stdin.close()
            try:
                await asyncio.wait_for(self.proc.wait(), 5)
            except asyncio.TimeoutError:
                self.proc.kill()
                await self.proc.wait()
        return 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("login", help="sign in through the browser and store a refresh token")
    run = sub.add_parser("run", help="connect to the relay and serve SolidWorks")
    run.add_argument("--url", required=True)
    run.add_argument("--dev-user", help="send X-Consumer-Username directly (local relay only, no login)")
    run.add_argument("-v", "--verbose", action="store_true", help="log full message bodies")
    args = ap.parse_args()

    if args.cmd == "login":
        print(f"Signed in as {sso.login()}. Token stored in {sso.token_path()}")
        return

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("websockets").setLevel(logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    sys.exit(asyncio.run(Worker(args.url, args.dev_user).run()))


if __name__ == "__main__":
    main()
