from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.services.simulation_service import generate_simulation

router = APIRouter(
    prefix="/api/simulation",
    tags=["Simulation"],
)


class SimulationRequest(BaseModel):
    number_of_bots: int = Field(default=5, ge=1, le=20)
    attempts_per_bot: int = Field(default=4, ge=1, le=20)
    coordination_mode: str = Field(default="round_robin")
    password_length: int = Field(default=8, ge=4, le=32)


@router.post("/run")
def run_simulation(request: SimulationRequest):
    """Create configurable synthetic SSH failure events, without SSH logins."""
    if request.coordination_mode not in {"round_robin", "sequential"}:
        raise HTTPException(
            status_code=422,
            detail="coordination_mode must be round_robin or sequential.",
        )

    try:
        result = generate_simulation(
            number_of_bots=request.number_of_bots,
            attempts_per_bot=request.attempts_per_bot,
            coordination_mode=request.coordination_mode,
            password_length=request.password_length,
        )
        result.pop("events", None)
        return result
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail="Simulation failed. Check the backend logs for details.",
        ) from error
