"""SolidWorks MCP relay.

Bridges MCP Streamable HTTP callers (POST /mcp) to the caller's own Windows worker,
which holds an outbound WebSocket (GET /ws). Messages pass through unchanged except
for request ids, which are rewritten so several client sessions can share one worker.

Both endpoints identify the user by X-Consumer-Username, which the gateway sets after
authentication. The gateway also sends X-Relay-Secret; a request without the matching
RELAY_SECRET is refused, so a caller who reaches the relay directly cannot pick a user.

Run:  RELAY_SECRET=<secret> python relay.py --host 0.0.0.0 --port 9001
      python relay.py   (local testing only: loopback, no secret)
"""

import argparse
import asyncio
import hmac
import itertools
import json
import logging
import os
import sys

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route, WebSocketRoute
from starlette.websockets import WebSocket, WebSocketDisconnect

USER_HEADER = "x-consumer-username"
SECRET_HEADER = "x-relay-secret"
SECRET = os.environ.get("RELAY_SECRET", "")
CALL_TIMEOUT_S = 600

log = logging.getLogger("relay")


class Worker:
    def __init__(self, user: str, ws: WebSocket):
        self.user = user
        self.ws = ws
        self.pending: dict[str, asyncio.Future] = {}


workers: dict[str, Worker] = {}
_ids = itertools.count(1)


def rpc_error(msg_id, code: int, message: str, status: int) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}},
                        status_code=status)


def caller(headers) -> str | None:
    """The authenticated user, or None unless the request came through the gateway."""
    if SECRET and not hmac.compare_digest(headers.get(SECRET_HEADER, ""), SECRET):
        return None
    return headers.get(USER_HEADER) or None


async def health(request: Request) -> Response:
    return JSONResponse({"status": "ok"})


async def mcp_endpoint(request: Request) -> Response:
    if request.method != "POST":
        return Response(status_code=405, headers={"Allow": "POST"})
    user = caller(request.headers)
    if not user:
        return rpc_error(None, -32001, "no authenticated user", 401)
    try:
        msg = await request.json()
    except json.JSONDecodeError:
        return rpc_error(None, -32700, "parse error", 400)
    if not isinstance(msg, dict):
        return rpc_error(None, -32600, "batches are not supported", 400)

    method, client_id = msg.get("method"), msg.get("id")
    worker = workers.get(user)
    if worker is None:
        log.info("%s %s: no worker connected", user, method)
        return rpc_error(client_id, -32002, "SolidWorks offline: no worker connected for this user", 503)

    # Notifications and client responses need no reply.
    if method is None or client_id is None:
        await worker.ws.send_text(json.dumps(msg))
        return Response(status_code=202)

    relay_id = f"r{next(_ids)}"
    fut = asyncio.get_running_loop().create_future()
    worker.pending[relay_id] = fut
    log.info("%s -> %s id=%s (relay %s)", user, method, client_id, relay_id)
    try:
        await worker.ws.send_text(json.dumps({**msg, "id": relay_id}))
        reply = await asyncio.wait_for(fut, CALL_TIMEOUT_S)
    except asyncio.TimeoutError:
        return rpc_error(client_id, -32003, "SolidWorks worker timed out", 504)
    except ConnectionError as e:
        return rpc_error(client_id, -32002, f"SolidWorks offline: {e}", 503)
    finally:
        worker.pending.pop(relay_id, None)
    reply["id"] = client_id
    log.info("%s <- %s id=%s %s", user, method, client_id, "error" if "error" in reply else "ok")
    return JSONResponse(reply)


async def ws_endpoint(ws: WebSocket) -> None:
    user = caller(ws.headers)
    if not user:
        await ws.close(code=4401)
        return
    await ws.accept()
    old = workers.get(user)
    worker = workers[user] = Worker(user, ws)
    if old is not None:
        log.info("%s: worker replaced", user)
        await _drop(old, "worker replaced by a new connection")
        try:
            await old.ws.close(code=4409)
        except Exception:
            pass
    log.info("%s: worker connected", user)
    try:
        while True:
            msg = json.loads(await ws.receive_text())
            fut = worker.pending.get(msg.get("id")) if "method" not in msg else None
            if fut is not None and not fut.done():
                fut.set_result(msg)
            else:
                # Server-initiated messages (logging, progress) have no POST to answer yet.
                log.debug("%s: dropped unsolicited %s", user, msg.get("method") or msg.get("id"))
    except WebSocketDisconnect:
        pass
    finally:
        if workers.get(user) is worker:
            del workers[user]
            log.info("%s: worker disconnected", user)
        await _drop(worker, "worker disconnected")


async def _drop(worker: Worker, reason: str) -> None:
    for fut in worker.pending.values():
        if not fut.done():
            fut.set_exception(ConnectionError(reason))


app = Starlette(routes=[
    Route("/health", health),
    Route("/mcp", mcp_endpoint, methods=["GET", "POST", "DELETE"]),
    WebSocketRoute("/ws", ws_endpoint),
])

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    if not SECRET:
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            sys.exit("RELAY_SECRET is required unless the relay listens on loopback only")
        log.warning("RELAY_SECRET not set: trusting X-Consumer-Username from any local caller")
    uvicorn.run(app, host=args.host, port=args.port, ws_ping_interval=30, ws_ping_timeout=30)
