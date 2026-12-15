
import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.config import (
    APP_NAME, AUTO_DETECTION_ENABLED, DETECTION_INTERVAL_SECONDS,
)
from app.services.detection_service import scan_splunk_for_attacks
from app.db.database import create_incidents_table
from app.api.incidents import router as incidents_router
from app.api.detection import router as detection_router
from app.api.dashboard import router as dashboard_router
from fastapi.middleware.cors import CORSMiddleware
from app.api.simulation import router as simulation_router


logger = logging.getLogger("ssh_sentinel")

async def periodic_detection_worker():
    """Periodically scan Splunk without blocking the FastAPI event loop."""
    while True:
        try:
            await asyncio.sleep(DETECTION_INTERVAL_SECONDS)
            result = await asyncio.to_thread(scan_splunk_for_attacks)
            if result.get("scan_skipped"):
                logger.info("Automatic detection scan skipped: %s", result.get("reason"))
            else:
                logger.info(
                    "Automatic detection scan complete: standard_new=%s distributed_new=%s",
                    result.get("standard_new_incidents_created", 0),
                    result.get("distributed_new_incidents_created", 0),
                )
        except asyncio.CancelledError:
            break
        except Exception:
            logger.exception("Automatic detection worker scan failed; will retry")

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize database and manage the optional detection worker."""
    create_incidents_table()
    worker_task = None
    if AUTO_DETECTION_ENABLED:
        logger.info("Automatic detection enabled; interval=%ss", DETECTION_INTERVAL_SECONDS)
        worker_task = asyncio.create_task(periodic_detection_worker())
    else:
        logger.info("Automatic detection disabled; manual scans remain available")
    try:
        yield
    finally:
        if worker_task is not None:
            worker_task.cancel()
            try:
                await worker_task
            except asyncio.CancelledError:
                pass


app = FastAPI(
    title=APP_NAME,
    description="SSH brute-force detection and incident management API",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(incidents_router)
app.include_router(detection_router)
app.include_router(dashboard_router)
app.include_router(simulation_router)


@app.get("/health", tags=["Health"])
def health_check():
    """Check whether the backend is running."""

    return {
        "status": "healthy",
        "service": APP_NAME,
    }
