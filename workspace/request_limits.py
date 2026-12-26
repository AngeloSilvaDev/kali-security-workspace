"""Bounded API request admission and body collection, before validation."""

import asyncio
import time

from starlette.responses import JSONResponse


class RequestLimits:
    def __init__(self, app):
        self.app = app
        self.inflight = 0

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] != "http"
            or scope["method"] != "POST"
            or not scope["path"].startswith("/api/")
        ):
            await self.app(scope, receive, send)
            return
        path = scope["path"]
        limit = (
            8 * 1024 * 1024
            if path.startswith("/api/file-jobs/")
            else 1024 * 1024
            if "/imports/" in path
            else 64 * 1024
        )
        headers = dict(scope["headers"])
        length = headers.get(b"content-length")
        if length is not None and (
            not length.isdigit() or len(length) > 12 or int(length) > limit
        ):
            await JSONResponse(
                {"detail": "Request body too large or invalid length"}, status_code=413
            )(scope, receive, send)
            return
        if self.inflight >= 4:
            await JSONResponse(
                {"detail": "Too many active requests; try again"}, status_code=429
            )(scope, receive, send)
            return
        self.inflight += 1
        try:
            body = bytearray()
            deadline = time.monotonic() + 15
            while True:
                try:
                    msg = await asyncio.wait_for(
                        receive(), timeout=max(0, deadline - time.monotonic())
                    )
                except TimeoutError:
                    await JSONResponse(
                        {"detail": "Request upload timed out"}, status_code=408
                    )(scope, receive, send)
                    return
                if msg["type"] == "http.disconnect":
                    return
                chunk = msg.get("body", b"")
                if len(body) + len(chunk) > limit:
                    await JSONResponse(
                        {"detail": "Request body too large"}, status_code=413
                    )(scope, receive, send)
                    return
                body.extend(chunk)
                if not msg.get("more_body", False):
                    break
            packet = {"type": "http.request", "body": bytes(body), "more_body": False}
            body.clear()
            delivered = False

            async def replay():
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return packet
                return await receive()

            await self.app(scope, replay, send)
        finally:
            self.inflight -= 1
