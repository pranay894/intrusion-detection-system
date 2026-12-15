

import json

import os

import time as time_module

import secrets

from datetime import datetime, time, timezone

from typing import Literal
from unittest import result

from fastapi import APIRouter, HTTPException, Query, Header

from pydantic import BaseModel, IPvAnyAddress

from app.config import AUTO_RESPONSE_ENABLED
from app.services.response_agent_service import request_ip_block

from app.db.database import (
    get_recent_incidents,
    get_recent_distributed_incidents,
    update_incident_status,
    create_simulated_response_action,
    get_recent_response_actions,
    expire_response_actions,
    create_block_approval,
    get_block_approval,
    update_block_approval,
    claim_block_approval,
    expire_pending_block_approval,
)

router = APIRouter(

    prefix="/api/incidents",

    tags=["Incidents"],

)

# ---------------------------------------

# Request models

# ---------------------------------------

class IncidentStatusUpdate(BaseModel):

    status: Literal["NEW", "INVESTIGATING", "RESOLVED"]

class IPBlockRequest(BaseModel):

    ip: IPvAnyAddress

# ---------------------------------------

# Admin authorization

# ---------------------------------------

def verify_admin_key(x_admin_key: str = Header(None)):

    expected = os.getenv("SSH_SENTINEL_ADMIN_KEY")

    if not expected or not x_admin_key:

        raise HTTPException(

            status_code=401,

            detail="Admin authorization required."

        )

    if not secrets.compare_digest(x_admin_key, expected):

        raise HTTPException(

            status_code=403,

            detail="Invalid admin key."

        )

# ---------------------------------------

# Standard incident retrieval

# ---------------------------------------

@router.get("/")

def list_incidents(

    limit: int = Query(default=50, ge=1, le=500),

):

    try:

        incidents = get_recent_incidents(limit=limit)

        return {

            "total": len(incidents),

            "incidents": [dict(incident) for incident in incidents],

        }

    except Exception as error:
        raise HTTPException(

            status_code=500,

            detail="Unable to retrieve incidents from the database."

        ) from error

# ---------------------------------------

# Distributed incident retrieval

# ---------------------------------------

@router.get("/distributed")

def list_distributed_incidents(

    limit: int = Query(default=50, ge=1, le=500),

    origin: str = Query(default="LIVE"),

):

    try:

        if origin not in ("LIVE", "SIMULATED", "ALL"):

            raise HTTPException(

                status_code=400,

                detail="Invalid origin. Use LIVE, SIMULATED, or ALL."

            )

        incidents = get_recent_distributed_incidents(

            limit=limit,

            origin=origin,

        )

        results = []

        for incident in incidents:

            item = dict(incident)

            item["source_ips"] = json.loads(item["source_ips"])

            item["origin"] = (

                "SIMULATED"

                if item["simulation_id"] is not None

                else "LIVE"

            )

            results.append(item)

        return {

            "total": len(results),

            "incidents": results,

        }

    except HTTPException:

        raise

    except Exception as error:
        raise HTTPException(

            status_code=500,

            detail="Unable to retrieve distributed incidents."

        ) from error

# ---------------------------------------

# Standard incident status update

# ---------------------------------------

@router.patch("/{incident_id}/status")

def update_standard_incident(

    incident_id: int,

    request: IncidentStatusUpdate,

):

    try:

        updated = update_incident_status(

            incident_id,

            request.status,

            distributed=False,

        )

        if not updated:

            raise HTTPException(

                status_code=404,

                detail="Incident not found."

            )

        return {

            "message": "Incident status updated successfully",

            "incident_id": incident_id,

            "status": request.status,

        }

    except HTTPException:

        raise

    except ValueError as error:

        raise HTTPException(

            status_code=400,

            detail=str(error),

        ) from error

# ---------------------------------------

# Distributed incident status update

# ---------------------------------------

@router.patch("/distributed/{incident_id}/status")

def update_distributed_incident(

    incident_id: int,

    request: IncidentStatusUpdate,

):

    try:

        updated = update_incident_status(

            incident_id,

            request.status,

            distributed=True,

        )

        if not updated:

            raise HTTPException(

                status_code=404,

                detail="Distributed incident not found."

            )

        return {

            "message": "Distributed incident status updated successfully",

            "incident_id": incident_id,

            "status": request.status,

        }

    except HTTPException:

        raise

    except ValueError as error:

        raise HTTPException(

            status_code=400,

            detail=str(error),

        ) from error

# ---------------------------------------

# Simulated automated response

# ---------------------------------------

def execute_simulated_response(incident_id, incident_type):

    """

    Record a simulated temporary account protection action.

    No real SSH account is locked.

    """

    try:

        if incident_type == "DISTRIBUTED":

            incidents = get_recent_distributed_incidents(limit=500)

        else:

            incidents = get_recent_incidents(limit=500)

        incident = next(

            (

                item for item in incidents

                if item["id"] == incident_id

            ),

            None,

        )

        if incident is None:

            raise HTTPException(

                status_code=404,

                detail="Incident not found."

            )

        if incident["severity"] != "HIGH":

            raise HTTPException(

                status_code=400,

                detail="Automated response is only available for HIGH severity incidents."

            )

        if incident["status"] == "RESOLVED":

            raise HTTPException(

                status_code=400,

                detail="Cannot initiate a response for a resolved incident."

            )

        response_id = create_simulated_response_action(

            incident_type=incident_type,

            incident_id=incident_id,

            username=incident["username"],

            duration_minutes=2,

        )

        agent_results = []
        if AUTO_RESPONSE_ENABLED:
            if incident_type == "STANDARD":
                src_ip = incident["src_ip"] if isinstance(incident, dict) else incident["src_ip"]
                if src_ip:
                    agent_results.append(request_ip_block(src_ip))
            elif incident_type == "DISTRIBUTED":
                raw_ips = incident["source_ips"] if isinstance(incident, dict) else incident["source_ips"]
                if isinstance(raw_ips, str):
                    raw_ips = [raw_ips]
                for ip in set(raw_ips or []):
                    agent_results.append(request_ip_block(ip))

        return {

            "message": "Simulated automated response recorded successfully",

            "response_id": response_id,

            "incident_id": incident_id,

            "username": incident["username"],

            "action": "SIMULATED_ACCOUNT_PROTECTION",

            "status": "ACTIVE",

            "duration_minutes": 2,

            "real_account_locked": False,

        }

    except HTTPException:

        raise

    except Exception as error:
        raise HTTPException(

            status_code=500,

            detail="Unable to execute simulated response."

        ) from error

# ---------------------------------------

# Standard incident simulated response

# ---------------------------------------

@router.post("/{incident_id}/simulate-response")

def respond_to_standard_incident(incident_id: int):

    return execute_simulated_response(

        incident_id,

        "STANDARD",

    )

# ---------------------------------------

# Distributed incident simulated response

# ---------------------------------------

@router.post("/distributed/{incident_id}/simulate-response")

def respond_to_distributed_incident(incident_id: int):

    return execute_simulated_response(

        incident_id,

        "DISTRIBUTED",

    )

# ---------------------------------------

# Response action history

# ---------------------------------------

@router.get("/responses")

def list_response_actions(

    limit: int = Query(default=50, ge=1, le=500),

):

    try:

        actions = get_recent_response_actions(limit=limit)

        return {

            "total": len(actions),

            "response_actions": actions,

        }

    except Exception as error:
        raise HTTPException(

            status_code=500,

            detail="Unable to retrieve response actions."

        ) from error

# ---------------------------------------

# Expire simulated response actions

# ---------------------------------------

@router.post("/responses/expire")

def expire_responses():

    try:

        expired_count = expire_response_actions()

        return {

            "message": "Response expiration check completed",

            "expired_actions": expired_count,

        }

    except Exception as error:
        raise HTTPException(

            status_code=500,

            detail="Unable to expire response actions."

        ) from error

# ---------------------------------------

# Request IP block - approval required

# ---------------------------------------

@router.post("/{incident_id}/request-ip-block")

def request_standard_ip_block(

    incident_id: int,

    request: IPBlockRequest,

    x_admin_key: str = Header(None),

):

    verify_admin_key(x_admin_key)

    incidents = get_recent_incidents(limit=500)

    incident = next(

        (

            item for item in incidents

            if item["id"] == incident_id

        ),

        None,

    )

    if not incident:

        raise HTTPException(

            status_code=404,

            detail="Incident not found."

        )

    if incident["severity"] != "HIGH":

        raise HTTPException(

            status_code=400,

            detail="Only HIGH severity incidents qualify."

        )

    if incident["status"] == "RESOLVED":

        raise HTTPException(

            status_code=400,

            detail="Cannot block IP for a resolved incident."

        )

    selected_ip = str(request.ip)

    if selected_ip != incident["src_ip"]:

        raise HTTPException(

            status_code=400,

            detail="IP does not belong to this incident."

        )

    approval_id = create_block_approval(

        "STANDARD",

        incident_id,

        selected_ip,

    )

    return {

        "message": "IP block approval request created.",

        "approval_id": approval_id,

        "incident_id": incident_id,

        "source_ip": selected_ip,

        "status": "PENDING",

        "approval_expires_in_minutes": 5,

    }

# ---------------------------------------

# Approve IP block

# ---------------------------------------

@router.post("/approve-ip-block/{approval_id}")

def approve_ip_block(

    approval_id: int,

    x_admin_key: str = Header(None),

):

    verify_admin_key(x_admin_key)

    approval = get_block_approval(approval_id)

    if not approval:

        raise HTTPException(

            status_code=404,

            detail="Approval not found.",

        )

    if approval["status"] != "PENDING":

        raise HTTPException(

            status_code=409,

            detail="Approval is already being processed or completed.",

        )

    # Expire pending approvals through the dedicated conditional DB update.

    expires = datetime.fromisoformat(approval["expires_at"])

    if expires.tzinfo is None:

        expires = expires.replace(tzinfo=timezone.utc)

    if expires <= datetime.now(timezone.utc):

        expire_pending_block_approval(approval_id)

        raise HTTPException(

            status_code=400,

            detail="Approval request expired.",

        )

    if approval["incident_type"] != "STANDARD":

        raise HTTPException(

            status_code=400,

            detail="Unsupported incident type.",

        )

    # Check eligibility before claiming, so invalid requests remain reviewable.

    incidents = get_recent_incidents(limit=500)

    incident = next(

        (

            item for item in incidents

            if item["id"] == approval["incident_id"]

        ),

        None,

    )

    if (

        not incident

        or incident["severity"] != "HIGH"

        or incident["status"] == "RESOLVED"

        or incident["src_ip"] != approval["source_ip"]

    ):

        raise HTTPException(

            status_code=400,

            detail="Incident is no longer eligible for blocking.",

        )

    # Atomic conditional update prevents two requests from proceeding.

    if not claim_block_approval(approval_id):

        latest = get_block_approval(approval_id)

        if latest and latest["status"] == "PENDING":

            expire_pending_block_approval(approval_id)

        raise HTTPException(

            status_code=409,

            detail="Approval could not be claimed. It may have expired or already been processed.",

        )

    # Re-check after claiming in case the incident changed during the claim.

    incidents = get_recent_incidents(limit=500)

    incident = next(

        (

            item for item in incidents

            if item["id"] == approval["incident_id"]

        ),

        None,

    )

    if (

        not incident

        or incident["severity"] != "HIGH"

        or incident["status"] == "RESOLVED"

        or incident["src_ip"] != approval["source_ip"]

    ):

        update_block_approval(

            approval_id,

            "REJECTED",

            {"reason": "Incident is no longer eligible for blocking."},

        )

        raise HTTPException(

            status_code=400,

            detail="Incident is no longer eligible for blocking.",

        )

    try:

        
        debug_start = time_module.monotonic()

        print("[APPROVAL DEBUG] Calling Ubuntu agent...")
        print(f"[APPROVAL DEBUG] Source IP: {approval['source_ip']}")

        result = request_ip_block(approval["source_ip"])

        print(
            f"[APPROVAL DEBUG] Agent call finished in "
            f"{time_module.monotonic() - debug_start:.2f}s"
        )
        print(f"[APPROVAL DEBUG] Result: {result}")

        if not isinstance(result, dict) or not result.get("success"):

            failure_result = (

                result if isinstance(result, dict)

                else {"error": "Invalid response from Ubuntu response agent."}

            )

            update_block_approval(

                approval_id,

                "FAILED",

                failure_result,

            )

            raise HTTPException(

                status_code=502,

                detail=failure_result,

            )

        finalized = update_block_approval(

            approval_id,

            "APPROVED",

            result,

        )

        if not finalized:

            raise HTTPException(

                status_code=500,

                detail="Agent accepted the request, but approval state could not be finalized. Manual review is required.",

            )

        return {

            "message": "Approval accepted. Request sent to Ubuntu response agent.",

            "approval_id": approval_id,

            "incident_id": approval["incident_id"],

            "source_ip": approval["source_ip"],

            "agent_result": result,

        }

    except HTTPException:

        raise

    except Exception as error:

        update_block_approval(

            approval_id,

            "FAILED",

            {"error": str(error)},

        )

        raise HTTPException(

            status_code=502,

            detail="Unable to contact the Ubuntu response agent.",

        ) from error
