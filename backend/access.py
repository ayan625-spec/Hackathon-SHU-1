import asyncio
import hashlib
import json
import os
import re
import secrets
import time
from collections import deque
from threading import Lock
from urllib.parse import urlsplit

from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse


def production_mode():
    mode = os.getenv("DEVFLOW_MODE", "local")
    if mode not in {"local", "production"}:
        raise RuntimeError("DEVFLOW_MODE must be local or production.")
    return mode == "production"


def allowed_origins(production):
    default = "" if production else "http://localhost:8501,http://127.0.0.1:8501"
    origins = [origin.strip() for origin in os.getenv("ALLOWED_ORIGINS", default).split(",") if origin.strip()]
    if production:
        for origin in origins:
            parsed = urlsplit(origin)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                    or origin != f"https://{parsed.netloc}" or "*" in origin):
                raise RuntimeError("ALLOWED_ORIGINS requires exact HTTPS origins.")
        if not origins:
            raise RuntimeError("Set ALLOWED_ORIGINS to the production frontend origin.")
    return origins


def access_keys():
    try:
        keys = json.loads(os.environ["DEVFLOW_ACCESS_KEYS"])
        if (not isinstance(keys, dict) or not 1 <= len(keys) <= 100 or len(set(keys.values())) != len(keys)
                or any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", name) or not re.fullmatch(r"[a-f0-9]{64}", digest)
                       for name, digest in keys.items())):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise RuntimeError("DEVFLOW_ACCESS_KEYS requires a JSON object of unique SHA-256 digests keyed by user ID.") from None
    return tuple(keys.items())


class ProductionAccess:
    def __init__(self, app, keys):
        self.app = app
        self.keys = keys
        self.times = {}
        self.lock = Lock()
        self.expensive_requests = asyncio.Semaphore(2)

    def authenticate(self, authorization):
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            return None
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        identity = None
        for owner, expected in self.keys:
            if secrets.compare_digest(digest, expected):
                identity = owner
        return identity

    def rate_limit(self, owner, path, method):
        policies = [("api", 180, 60)]
        if method == "POST" and path == "/api/scans":
            policies.append(("scan", 8, 3600))
        if method == "POST" and path == "/api/remediate":
            policies.append(("remediate", 10, 60))
        now = time.monotonic()
        with self.lock:
            queues = []
            for name, limit, window in policies:
                queue = self.times.setdefault((owner, name), deque())
                while queue and queue[0] <= now - window:
                    queue.popleft()
                if len(queue) >= limit:
                    return max(1, int(queue[0] + window - now) + 1)
                queues.append(queue)
            for queue in queues:
                queue.append(now)
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/api/"):
            await self.app(scope, receive, send)
            return
        request = Request(scope, receive)
        owner = self.authenticate(request.headers.get("authorization", ""))
        if owner is None:
            response = JSONResponse({"detail": "A valid workspace access token is required."}, 401,
                                    headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"})
            await response(scope, receive, send)
            return
        request.state.owner = owner
        retry = self.rate_limit(owner, scope["path"].rstrip("/"), request.method)
        if retry:
            response = JSONResponse({"detail": "Request limit reached. Try again later."}, 429,
                                    headers={"Retry-After": str(retry), "Cache-Control": "no-store"})
            await response(scope, receive, send)
            return
        app_receive = receive
        if request.method == "POST":
            body = bytearray()
            try:
                async with asyncio.timeout(8):
                    async for chunk in request.stream():
                        if len(body) + len(chunk) > 8192:
                            response = JSONResponse({"detail": "Request body exceeds 8 KiB."}, 413,
                                                    headers={"Cache-Control": "no-store"})
                            await response(scope, receive, send)
                            return
                        body.extend(chunk)
            except ClientDisconnect:
                return
            except TimeoutError:
                response = JSONResponse({"detail": "Request body timed out."}, 408,
                                        headers={"Cache-Control": "no-store"})
                await response(scope, receive, send)
                return

            read = False

            async def replay():
                nonlocal read
                if read:
                    return await receive()
                read = True
                return {"type": "http.request", "body": bytes(body)}

            app_receive = replay
        path = scope["path"]
        expensive = path == "/api/remediate" or (request.method == "GET" and path.startswith("/api/scans/")
                                                 and not path.endswith("/status"))
        if not expensive:
            await self.app(scope, app_receive, send)
            return
        if self.expensive_requests.locked():
            response = JSONResponse({"detail": "Report workers are busy. Try again shortly."}, 429,
                                    headers={"Retry-After": "5", "Cache-Control": "no-store"})
            await response(scope, receive, send)
            return
        async with self.expensive_requests:
            await self.app(scope, app_receive, send)
