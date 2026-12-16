"""FastAPI app: workspace routes + approval routes + the static UI (guardian/api/static/).

Start with `python -m guardian ui` (http://127.0.0.1:8080).
"""

from __future__ import annotations

from pathlib import Path

from urllib.parse import urlsplit

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from ..env import load_dotenv
from ..v2 import pipeline
from .routes_approval import router as approval_router
from .routes_workspaces import router as workspace_router

STATIC = Path(__file__).parent / "static"


def create_app() -> FastAPI:
    app = FastAPI(title="Supply Chain Guardian", docs_url="/api/docs", redoc_url=None)
    load_dotenv()
    pipeline.recover()
    # local app with an approval button: refuse other host names (DNS rebinding) and requests sent by other sites
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])

    @app.middleware("http")
    async def same_site(request, call_next):
        origin = request.headers.get("origin")
        if request.method not in ("GET", "HEAD") and origin and urlsplit(origin).netloc != request.headers.get("host"):
            return JSONResponse({"detail": "requests from other sites are refused"}, 403)
        return await call_next(request)

    app.include_router(workspace_router)
    app.include_router(approval_router)

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


app = create_app()
