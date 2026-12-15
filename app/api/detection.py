
import logging

from fastapi import APIRouter, HTTPException
from app.services.detection_service import scan_splunk_for_attacks

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/detection",
    tags=["Detection"],
)


@router.post("/scan")
def run_detection_scan():
    """Scan Splunk and evaluate grouped failed-login events."""

    try:
        return scan_splunk_for_attacks()

    except Exception as error:
        logger.exception("Splunk detection scan failed")

        raise HTTPException(
            status_code=502,
            detail="The Splunk detection scan failed."
        ) from error
