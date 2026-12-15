import sqlite3

import json



from datetime import datetime, timedelta, timezone



from app.config import PROJECT_ROOT





DB_PATH = PROJECT_ROOT / "ssh_incidents.db"





# ---------------------------------------

# Database connection

# ---------------------------------------



def get_db_connection():

    """Open a connection to the SQLite database."""



    connection = sqlite3.connect(DB_PATH)

    connection.row_factory = sqlite3.Row



    return connection





# ---------------------------------------

# Table initialization

# ---------------------------------------



def create_incidents_table():

    """Create all incident and response tables."""



    connection = get_db_connection()



    try:

        # Standard per-IP incidents

        connection.execute("""

            CREATE TABLE IF NOT EXISTS incidents (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                src_ip TEXT NOT NULL,

                username TEXT NOT NULL,

                failed_attempts INTEGER NOT NULL,

                first_seen TEXT NOT NULL,

                last_seen TEXT NOT NULL,

                severity TEXT NOT NULL DEFAULT 'MEDIUM',

                status TEXT NOT NULL DEFAULT 'NEW'

            )

        """)



        # Account-centric distributed incidents

        connection.execute("""

            CREATE TABLE IF NOT EXISTS distributed_incidents (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                username TEXT NOT NULL,

                failed_attempts INTEGER NOT NULL,

                unique_source_ips INTEGER NOT NULL,

                source_ips TEXT NOT NULL,

                first_seen TEXT NOT NULL,

                last_seen TEXT NOT NULL,

                severity TEXT NOT NULL DEFAULT 'HIGH',

                status TEXT NOT NULL DEFAULT 'NEW',

                simulation_id TEXT

            )

        """)



        # Automated response audit table

        connection.execute("""

            CREATE TABLE IF NOT EXISTS response_actions (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                incident_type TEXT NOT NULL,

                incident_id INTEGER NOT NULL,

                username TEXT NOT NULL,

                action TEXT NOT NULL,

                status TEXT NOT NULL DEFAULT 'ACTIVE',

                created_at TEXT NOT NULL,

                expires_at TEXT NOT NULL,

                details TEXT

            )

        """)
        
        
        # Add origin classification to existing standard incidents.
        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        if "origin" not in columns:
            connection.execute(
                "ALTER TABLE incidents ADD COLUMN origin TEXT"
            )

        # Classify historical records using verified lab evidence.
        connection.execute("""
            UPDATE incidents
            SET origin = 'HISTORICAL_TEST'
            WHERE id BETWEEN 1 AND 8
        """)

        connection.execute("""
            UPDATE incidents
            SET origin = 'LIVE'
            WHERE id = 9
              AND src_ip = '10.187.13.119'
              AND username = 'invalid_test_user'
        """)

        connection.execute("""
            UPDATE incidents
            SET origin = 'HISTORICAL_TEST'
            WHERE origin IS NULL
        """)
        
        connection.execute("""
            CREATE TABLE IF NOT EXISTS block_approvals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_type TEXT NOT NULL,
            incident_id INTEGER NOT NULL,
            source_ip TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            requested_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            approved_at TEXT,
            result TEXT
            )
        """)



        connection.commit()



    finally:

        connection.close()





# ---------------------------------------

# Standard per-IP incident functions

# ---------------------------------------



def find_existing_incident(

    src_ip,

    username,

    first_seen,

    last_seen

):

    """Find an overlapping incident for the same IP and username."""



    connection = get_db_connection()



    try:

        cursor = connection.execute("""

            SELECT *

            FROM incidents

            WHERE src_ip = ?

              AND username = ?

              AND first_seen <= ?

              AND last_seen >= ?

            ORDER BY id DESC

            LIMIT 1

        """, (

            src_ip,

            username,

            last_seen,

            first_seen,

        ))



        return cursor.fetchone()



    finally:

        connection.close()





def insert_incident(

    src_ip,

    username,

    failed_attempts,

    first_seen,

    last_seen,

    severity="MEDIUM",

):

    """Insert a standard SSH incident."""



    connection = get_db_connection()



    try:

        cursor = connection.execute("""

            INSERT INTO incidents (

                src_ip,

                username,

                failed_attempts,

                first_seen,

                last_seen,

                severity,
                
                origin

            )

            VALUES (?, ?, ?, ?, ?, ?, 'LIVE')

        """, (

            src_ip,

            username,

            failed_attempts,

            first_seen,

            last_seen,

            severity,

        ))



        connection.commit()



        return cursor.lastrowid



    finally:

        connection.close()


def escalate_incident(
    incident_id,
    failed_attempts,
    last_seen,
    severity="HIGH",
):
    """Escalate an existing standard incident."""

    connection = get_db_connection()

    try:
        connection.execute("""
            UPDATE incidents
            SET failed_attempts = ?,
                last_seen = ?,
                severity = ?
            WHERE id = ?
        """, (
            failed_attempts,
            last_seen,
            severity,
            incident_id,
        ))

        connection.commit()
        return True

    finally:
        connection.close()


# ---------------------------------------

# Distributed incident functions

# ---------------------------------------




def find_existing_distributed_incident(
    username,
    first_seen,
    last_seen,
    simulation_id=None,
):
    """
    Find an existing distributed incident without conflating
    live incidents and simulated incidents.

    Simulation IDs identify synthetic runs.
    Live incidents are deduplicated by username and
    overlapping event time, considering only live records.
    """

    connection = get_db_connection()

    try:
        if simulation_id and simulation_id != "live":
            cursor = connection.execute("""
                SELECT *
                FROM distributed_incidents
                WHERE simulation_id = ?
                ORDER BY id DESC
                LIMIT 1
            """, (simulation_id,))

        else:
            cursor = connection.execute("""
                SELECT *
                FROM distributed_incidents
                WHERE username = ?
                  AND first_seen <= ?
                  AND last_seen >= ?
                  AND simulation_id IS NULL
                ORDER BY id DESC
                LIMIT 1
            """, (
                username,
                last_seen,
                first_seen,
            ))

        return cursor.fetchone()

    finally:
        connection.close()


def insert_distributed_incident(

    username,

    failed_attempts,

    unique_source_ips,

    source_ips,

    first_seen,

    last_seen,

    severity="HIGH",

    simulation_id=None,

):

    """Insert an account-centric distributed attack incident."""



    connection = get_db_connection()



    try:

        cursor = connection.execute("""

            INSERT INTO distributed_incidents (

                username,

                failed_attempts,

                unique_source_ips,

                source_ips,

                first_seen,

                last_seen,

                severity,

                simulation_id

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?)

        """, (

            username,

            failed_attempts,

            unique_source_ips,

            json.dumps(source_ips),

            first_seen,

            last_seen,

            severity,

            simulation_id,

        ))



        connection.commit()



        return cursor.lastrowid



    finally:

        connection.close()






def get_recent_distributed_incidents(limit=10, origin="LIVE"):
    """Retrieve recent distributed incidents filtered by origin."""

    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or limit < 1
    ):
        raise ValueError("limit must be a positive integer")

    if origin not in ("LIVE", "SIMULATED", "ALL"):
        raise ValueError("Invalid incident origin")

    connection = get_db_connection()

    try:
        if origin == "LIVE":
            query = """
                SELECT *
                FROM distributed_incidents
                WHERE simulation_id IS NULL
                ORDER BY id DESC
                LIMIT ?
            """
            params = (limit,)

        elif origin == "SIMULATED":
            query = """
                SELECT *
                FROM distributed_incidents
                WHERE simulation_id IS NOT NULL
                ORDER BY id DESC
                LIMIT ?
            """
            params = (limit,)

        else:
            query = """
                SELECT *
                FROM distributed_incidents
                ORDER BY id DESC
                LIMIT ?
            """
            params = (limit,)

        cursor = connection.execute(query, params)
        return cursor.fetchall()

    finally:
        connection.close()

# ---------------------------------------

# Incident retrieval

# ---------------------------------------




def get_recent_incidents(limit=10, origin="LIVE"):
    """Retrieve recent standard incidents, filtered by origin."""

    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or limit < 1
    ):
        raise ValueError("limit must be a positive integer")

    if origin not in ("LIVE", "HISTORICAL_TEST", "ALL"):
        raise ValueError("Invalid incident origin")

    connection = get_db_connection()

    try:
        if origin == "ALL":
            cursor = connection.execute("""
                SELECT *
                FROM incidents
                ORDER BY id DESC
                LIMIT ?
            """, (limit,))
        else:
            cursor = connection.execute("""
                SELECT *
                FROM incidents
                WHERE origin = ?
                ORDER BY id DESC
                LIMIT ?
            """, (origin, limit))

        return cursor.fetchall()

    finally:
        connection.close()

# ---------------------------------------

# Incident status management

# ---------------------------------------



def update_incident_status(

    incident_id,

    status,

    distributed=False

):

    """Update the status of a standard or distributed incident."""



    allowed_statuses = {

        "NEW",

        "INVESTIGATING",

        "RESOLVED"

    }



    if status not in allowed_statuses:

        raise ValueError(

            "Status must be NEW, INVESTIGATING, or RESOLVED."

        )



    table = (

        "distributed_incidents"

        if distributed

        else "incidents"

    )



    connection = get_db_connection()



    try:

        cursor = connection.execute(

            f"""

            UPDATE {table}

            SET status = ?

            WHERE id = ?

            """,

            (status, incident_id),

        )



        connection.commit()



        if cursor.rowcount == 0:

            return False



        return True



    finally:

        connection.close()





# ---------------------------------------

# Automated response functions

# ---------------------------------------



def get_ip_strike_count(src_ip: str, window_minutes: int = 60) -> int:
    """Count prior automated blocks for this source IP within the recurrence window."""
    if not src_ip:
        return 0
    connection = get_db_connection()
    try:
        cutoff = (
            datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
        ).isoformat()
        standard_row = connection.execute("""
            SELECT COUNT(*) as strikes
            FROM response_actions ra
            JOIN incidents i ON ra.incident_id = i.id
            WHERE ra.incident_type = 'STANDARD'
              AND i.src_ip = ?
              AND ra.created_at >= ?
        """, (src_ip, cutoff)).fetchone()
        strikes = int(standard_row["strikes"]) if standard_row else 0

        dist_rows = connection.execute("""
            SELECT di.source_ips
            FROM response_actions ra
            JOIN distributed_incidents di ON ra.incident_id = di.id
            WHERE ra.incident_type = 'DISTRIBUTED'
              AND ra.created_at >= ?
        """, (cutoff,)).fetchall()
        for row in dist_rows:
            try:
                ips = json.loads(row["source_ips"] or "[]")
                if src_ip in ips:
                    strikes += 1
            except Exception:
                pass

        return strikes
    except Exception:
        return 0
    finally:
        connection.close()


def create_simulated_response_action(
    incident_type,
    incident_id,
    username,
    duration_minutes=2,
    strike=1,
):

    """

    Create a simulated temporary account protection action.



    This function only records an action in the database.

    It does not lock or modify any real system account.

    """



    if incident_type not in {"STANDARD", "DISTRIBUTED"}:

        raise ValueError("Invalid incident type.")



    if (

        not isinstance(duration_minutes, int)

        or isinstance(duration_minutes, bool)

        or duration_minutes < 1

    ):

        raise ValueError("Duration must be a positive integer.")



    connection = get_db_connection()



    try:

        now = datetime.now(timezone.utc)

        expires = now + timedelta(minutes=duration_minutes)



        now_string = now.isoformat()



        # Mark previously expired actions

        connection.execute("""

            UPDATE response_actions

            SET status = 'EXPIRED'

            WHERE status = 'ACTIVE'

              AND expires_at <= ?

        """, (now_string,))



        # Check for an existing active response

        existing = connection.execute("""

            SELECT id

            FROM response_actions

            WHERE incident_type = ?

              AND incident_id = ?

              AND status = 'ACTIVE'

            ORDER BY id DESC

            LIMIT 1

        """, (

            incident_type,

            incident_id,

        )).fetchone()



        if existing:

            connection.commit()

            return existing["id"]



        details = {
            "mode": "LIVE_FIREWALL",
            "duration_minutes": duration_minutes,
            "strike": strike,
            "real_account_locked": False,
            "description": f"Strike {strike}: {duration_minutes}-minute quarantine enforced via Windows Defender Firewall."
        }



        cursor = connection.execute("""

            INSERT INTO response_actions (

                incident_type,

                incident_id,

                username,

                action,

                status,

                created_at,

                expires_at,

                details

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?)

        """, (

            incident_type,

            incident_id,

            username,

            "SIMULATED_ACCOUNT_PROTECTION",

            "ACTIVE",

            now_string,

            expires.isoformat(),

            json.dumps(details),

        ))



        connection.commit()



        return cursor.lastrowid



    finally:

        connection.close()





def get_recent_response_actions(limit=10):

    """Retrieve recent automated response actions."""



    if (

        not isinstance(limit, int)

        or isinstance(limit, bool)

        or limit < 1

    ):

        raise ValueError("limit must be a positive integer")



    connection = get_db_connection()



    try:

        cursor = connection.execute("""

            SELECT *

            FROM response_actions

            ORDER BY id DESC

            LIMIT ?

        """, (limit,))



        results = [

            dict(row)

            for row in cursor.fetchall()

        ]



        for result in results:

            if result["details"]:

                result["details"] = json.loads(

                    result["details"]

                )



        return results



    finally:

        connection.close()





def expire_response_actions():

    """Mark expired simulated response actions."""



    now = datetime.now(timezone.utc).isoformat()



    connection = get_db_connection()



    try:

        cursor = connection.execute("""

            UPDATE response_actions

            SET status = 'EXPIRED'

            WHERE status = 'ACTIVE'

              AND expires_at <= ?

        """, (now,))



        connection.commit()



        return cursor.rowcount



    finally:

        connection.close()





# ---------------------------------------

# Database testing

# ---------------------------------------



if __name__ == "__main__":



    create_incidents_table()



    print("Database path:", DB_PATH)

    print("Incident tables initialized successfully.")



    incidents = get_recent_incidents(limit=10)

    distributed = get_recent_distributed_incidents(limit=10)

    responses = get_recent_response_actions(limit=10)



    print("Standard incidents:", len(incidents))

    print("Distributed incidents:", len(distributed))

    print("Response actions:", len(responses))

def create_block_approval(incident_type, incident_id, source_ip):
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=5)

    connection = get_db_connection()
    try:
        cursor = connection.execute("""
            INSERT INTO block_approvals (
                incident_type, incident_id, source_ip,
                status, requested_at, expires_at
            )
            VALUES (?, ?, ?, 'PENDING', ?, ?)
        """, (
            incident_type,
            incident_id,
            source_ip,
            now.isoformat(),
            expires.isoformat()
        ))

        connection.commit()
        return cursor.lastrowid
    finally:
        connection.close()


def get_block_approval(approval_id):
    connection = get_db_connection()
    try:
        row = connection.execute("""
            SELECT * FROM block_approvals WHERE id = ?
        """, (approval_id,)).fetchone()

        return dict(row) if row else None
    finally:
        connection.close()
        

def claim_block_approval(approval_id):
    """
    Atomically claim a pending, unexpired approval.
    Only one request can successfully claim it.
    """
    now = datetime.now(timezone.utc).isoformat()

    connection = get_db_connection()
    try:
        cursor = connection.execute("""
            UPDATE block_approvals
            SET status = 'PROCESSING',
                approved_at = ?
            WHERE id = ?
              AND status = 'PENDING'
              AND expires_at > ?
        """, (now, approval_id, now))

        connection.commit()
        return cursor.rowcount == 1

    finally:
        connection.close()



def update_block_approval(approval_id, status, result=None):
    allowed_statuses = {
        "APPROVED",
        "FAILED",
        "REJECTED",
    }

    if status not in allowed_statuses:
        raise ValueError("Invalid final approval status.")

    connection = get_db_connection()
    try:
        cursor = connection.execute("""
            UPDATE block_approvals
            SET status = ?,
                result = ?
            WHERE id = ?
              AND status = 'PROCESSING'
        """, (
            status,
            json.dumps(result) if result is not None else None,
            approval_id,
        ))

        connection.commit()
        return cursor.rowcount == 1

    finally:
        connection.close()


def expire_pending_block_approval(approval_id):
    now = datetime.now(timezone.utc).isoformat()

    connection = get_db_connection()
    try:
        cursor = connection.execute("""
            UPDATE block_approvals
            SET status = 'EXPIRED'
            WHERE id = ?
              AND status = 'PENDING'
              AND expires_at <= ?
        """, (approval_id, now))

        connection.commit()
        return cursor.rowcount == 1

    finally:
        connection.close()
