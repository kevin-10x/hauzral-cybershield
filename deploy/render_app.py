"""Serve the compiled client and API from one Render HTTPS origin."""
import asyncio
import base64
import hashlib
import json
import os
import re

import uvicorn
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

host = os.environ["RENDER_EXTERNAL_HOSTNAME"]
if not re.fullmatch(r"[a-z0-9-]+\.onrender\.com", host):
    raise ValueError("Expected a Render service hostname")
secret = os.environ.pop("CS_RENDER_SECRET")
if len(secret) < 32:
    raise ValueError("Generate a fresh Render secret")
os.environ.update(
    CS_AUTH_KEY=base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest()).decode(),
    CS_GOOGLE_CLIENT_ID="123284055132-gok0a3veei6g7ue7r44k3o6ageh0h248.apps.googleusercontent.com",
    CS_REGISTRATION_ENABLED="true",
    CS_ENVIRONMENT="production",
    CS_BROWSER_ORIGINS=json.dumps(["https://" + host]),
    CS_TRUSTED_HOSTS=json.dumps([host]),
)
if os.getenv("CS_MIGRATION_DATABASE_URL"):
    raise RuntimeError("Keep migration credentials outside the web service")

from app.main import app  # noqa: E402

# Keep concurrent password hashing within the free instance memory budget.
auth_slots = asyncio.Semaphore(2)


@app.middleware("http")
async def lab_limits(request, call_next):
    path = request.url.path.rstrip("/")
    if path.startswith("/api/v1/auth/") and request.method == "POST":
        if auth_slots.locked():
            return JSONResponse({"detail": "Try again shortly"}, status_code=429)
        async with auth_slots:
            return await call_next(request)
    return await call_next(request)


app.mount("/assets", StaticFiles(directory="dist/assets"))


@app.get("/{path:path}", include_in_schema=False)
def index(path: str):
    if path == "privacy":
        return FileResponse("privacy.html")
    if path.split("/", 1)[0] == "api":
        from fastapi import HTTPException
        raise HTTPException(404)
    return FileResponse("dist/index.html", headers={
        "Content-Security-Policy": "default-src 'self'; script-src 'self' https://accounts.google.com/gsi/client; style-src 'self' https://accounts.google.com/gsi/style; frame-src https://accounts.google.com/gsi/; connect-src 'self' https://accounts.google.com/gsi/; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Cross-Origin-Opener-Policy": "same-origin-allow-popups",
        "X-Content-Type-Options": "nosniff",
    })


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "10000")),
                access_log=False, proxy_headers=False)
