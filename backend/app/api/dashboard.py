
from fastapi import APIRouter, HTTPException

from app.db.database import get_db_connection
from app.services.splunk_service import (
    search_failed_login_timeline,
    search_top_targeted_usernames,
)

router = APIRouter(
    prefix="/api/dashboard",
    tags=["Dashboard"],
)


# ---------------------------------------
# Dashboard summary
# ---------------------------------------



@router.get("/summary")
def get_dashboard_summary():
    """Return statistics for live standard and distributed incidents."""

    connection = get_db_connection()

    try:
        # Only genuine SSH incidents
        standard = connection.execute("""
            SELECT
                COUNT(*) AS total_incidents,
                COALESCE(SUM(failed_attempts), 0) AS total_failed_attempts,
                SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END) AS high_severity,
                SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END) AS medium_severity,
                SUM(CASE WHEN status = 'NEW' THEN 1 ELSE 0 END) AS new_incidents,
                SUM(CASE WHEN status = 'INVESTIGATING' THEN 1 ELSE 0 END) AS investigating_incidents,
                SUM(CASE WHEN status = 'RESOLVED' THEN 1 ELSE 0 END) AS resolved_incidents
            FROM incidents
            WHERE origin = 'LIVE'
        """).fetchone()

        # Only genuine distributed SSH incidents
        distributed = connection.execute("""
            SELECT
                COUNT(*) AS total_incidents,
                COALESCE(SUM(failed_attempts), 0) AS total_failed_attempts,
                SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END) AS high_severity,
                SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END) AS medium_severity,
                SUM(CASE WHEN status = 'NEW' THEN 1 ELSE 0 END) AS new_incidents,
                SUM(CASE WHEN status = 'INVESTIGATING' THEN 1 ELSE 0 END) AS investigating_incidents,
                SUM(CASE WHEN status = 'RESOLVED' THEN 1 ELSE 0 END) AS resolved_incidents
            FROM distributed_incidents
            WHERE simulation_id IS NULL
        """).fetchone()

        standard_count = standard["total_incidents"]
        distributed_count = distributed["total_incidents"]

        # Combined live statistics
        total_high = (
            (standard["high_severity"] or 0)
            + (distributed["high_severity"] or 0)
        )

        total_medium = (
            (standard["medium_severity"] or 0)
            + (distributed["medium_severity"] or 0)
        )

        total_new = (
            (standard["new_incidents"] or 0)
            + (distributed["new_incidents"] or 0)
        )

        total_investigating = (
            (standard["investigating_incidents"] or 0)
            + (distributed["investigating_incidents"] or 0)
        )

        total_resolved = (
            (standard["resolved_incidents"] or 0)
            + (distributed["resolved_incidents"] or 0)
        )

        return {
            # Standard incident statistics
            "total_incidents": standard_count,
            "total_recorded_failed_attempts": standard["total_failed_attempts"],
            "high_severity": standard["high_severity"] or 0,
            "medium_severity": standard["medium_severity"] or 0,
            "new_incidents": standard["new_incidents"] or 0,
            "resolved_incidents": standard["resolved_incidents"] or 0,

            # Distributed incident statistics
            "total_distributed_incidents": distributed_count,
            "distributed_failed_attempts": distributed["total_failed_attempts"],
            "distributed_high_severity": distributed["high_severity"] or 0,
            "distributed_medium_severity": distributed["medium_severity"] or 0,
            "distributed_new_incidents": distributed["new_incidents"] or 0,
            "distributed_investigating_incidents": distributed["investigating_incidents"] or 0,
            "distributed_resolved_incidents": distributed["resolved_incidents"] or 0,

            # Combined live statistics
            "total_all_incidents": standard_count + distributed_count,
            "total_all_high_severity": total_high,
            "total_all_medium_severity": total_medium,
            "total_all_new_incidents": total_new,
            "total_all_investigating_incidents": total_investigating,
            "total_all_resolved_incidents": total_resolved,

            "total_all_failed_attempts": (
                standard["total_failed_attempts"]
                + distributed["total_failed_attempts"]
            ),
        }

    finally:
        connection.close()

# ---------------------------------------
# Attack timeline
# ---------------------------------------

@router.get("/timeline")
def get_dashboard_timeline(
    earliest: str = "-60m",
    latest: str = "now",
    span: str = "5m",
):
    """Return failed SSH login counts over time."""

    try:
        timeline = search_failed_login_timeline(
            earliest=earliest,
            latest=latest,
            span=span,
        )

        return {
            "total_buckets": len(timeline),
            "timeline": timeline,
        }

    except Exception as error:
        raise HTTPException(
            status_code=502,
            detail="Unable to retrieve the SSH attack timeline from Splunk.",
        ) from error


# ---------------------------------------
# Top targeted usernames
# ---------------------------------------

@router.get("/top-targets")
def get_dashboard_top_targets(
    earliest: str = "-60m",
    latest: str = "now",
    limit: int = 10,
):
    """Return usernames most frequently targeted by failed SSH logins."""

    from fastapi import Query

    if not 1 <= limit <= 100:
        raise HTTPException(
            status_code=400,
            detail="limit must be between 1 and 100",
        )

    try:
        targets = search_top_targeted_usernames(
            earliest=earliest,
            latest=latest,
            limit=limit,
        )

        return {
            "total_targets": len(targets),
            "targets": targets,
        }

    except Exception as error:
        raise HTTPException(
            status_code=502,
            detail="Unable to retrieve targeted usernames from Splunk.",
        ) from error
