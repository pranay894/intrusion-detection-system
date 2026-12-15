import os

import time

import requests



from dotenv import load_dotenv



from app.config import ENV_FILE, SPLUNK_HOST, DETECTION_WINDOW_MINUTES





# ---------------------------------------

# Splunk configuration

# ---------------------------------------



load_dotenv(ENV_FILE)



SPLUNK_USERNAME = os.getenv("SPLUNK_USERNAME")

SPLUNK_PASSWORD = os.getenv("SPLUNK_PASSWORD")



SPLUNK_VERIFY_TLS = (

    os.getenv("SPLUNK_VERIFY_TLS", "false").lower() == "true"

)



# Configurable index; defaults to our simulation index.

SPLUNK_INDEX = os.getenv("SPLUNK_INDEX", "ssh_simulation")



# ---------------------------------------

# Splunk connection

# ---------------------------------------



def _get_splunk_session():

    """Create an authenticated HTTP session for Splunk."""



    if not SPLUNK_USERNAME or not SPLUNK_PASSWORD:

        raise RuntimeError(

            "Missing SPLUNK_USERNAME or SPLUNK_PASSWORD in .env"

        )



    session = requests.Session()

    session.auth = (SPLUNK_USERNAME, SPLUNK_PASSWORD)

    session.verify = SPLUNK_VERIFY_TLS



    return session





def _run_splunk_search(search_query):

    """

    Execute a Splunk REST API search and return its results.

    """



    session = _get_splunk_session()



    try:

        response = session.post(

            f"{SPLUNK_HOST}/services/search/jobs",

            data={

                "search": search_query,

                "output_mode": "json",

            },

            timeout=30,

        )



        response.raise_for_status()



        sid = response.json()["sid"]



        deadline = time.monotonic() + 60



        while time.monotonic() < deadline:



            status_response = session.get(

                f"{SPLUNK_HOST}/services/search/jobs/{sid}",

                params={"output_mode": "json"},

                timeout=15,

            )



            status_response.raise_for_status()



            job = status_response.json()["entry"][0]["content"]



            if job.get("isFailed"):

                raise RuntimeError("Splunk search job failed.")



            if job.get("isDone"):

                break



            time.sleep(1)



        else:

            raise TimeoutError(

                "Splunk search did not finish within 60 seconds."

            )



        results_response = session.get(

            f"{SPLUNK_HOST}/services/search/jobs/{sid}/results",

            params={

                "output_mode": "json",

                "count": 0,

            },

            timeout=30,

        )



        results_response.raise_for_status()



        return results_response.json().get("results", [])



    finally:

        session.close()





# ---------------------------------------

# Standard per-IP failed login search

# ---------------------------------------




def search_failed_logins(earliest="-5m", latest="now"):
    """Search failed SSH logins grouped by source IP and username."""

    search_query = (
        f'search index={SPLUNK_INDEX} sourcetype=linux_secure '
        '"Failed password" '
        f'earliest={earliest} latest={latest} '
        r'| rex field=_raw "Failed password for '
        r'(?:invalid user )?(?<username>\S+) from '
        r'(?<src_ip>\d+\.\d+\.\d+\.\d+)" '
        '| stats count as failed_attempts '
        'earliest(_time) as first_seen '
        'latest(_time) as last_seen '
        'by src_ip username'
    )

    results = _run_splunk_search(search_query)

    events = []

    for result in results:
        try:
            events.append({
                "src_ip": result["src_ip"],
                "username": result["username"],
                "failed_attempts": int(result["failed_attempts"]),
                "first_seen": result["first_seen"],
                "last_seen": result["last_seen"],
            })
        except (KeyError, ValueError, TypeError):
            continue

    return events

# ---------------------------------------

# NEW: Distributed failed login search

# ---------------------------------------



def search_distributed_failed_logins(earliest=None, latest="now"):
    """Group failed SSH logins by targeted username across source IPs."""

    if earliest is None:
        earliest = f"-{DETECTION_WINDOW_MINUTES}m"

    search_query = (
        f'search index={SPLUNK_INDEX} sourcetype=linux_secure '
        '"Failed password" '
        f'earliest={earliest} latest={latest} '
        r'| rex field=_raw "Failed password for '
        r'(?:invalid user )?(?<username>\S+) from '
        r'(?<src_ip>\d+\.\d+\.\d+\.\d+)" '
        '| where isnotnull(username) AND isnotnull(src_ip) '
        '| stats count as failed_attempts '
        'dc(src_ip) as unique_source_ips '
        'values(src_ip) as source_ips '
        'earliest(_time) as first_seen '
        'latest(_time) as last_seen '
        'by username'
    )

    results = _run_splunk_search(search_query)
    events = []

    for result in results:
        try:
            source_ips = result["source_ips"]
            if isinstance(source_ips, str):
                source_ips = [source_ips]

            events.append({
                "username": result["username"],
                "failed_attempts": int(result["failed_attempts"]),
                "unique_source_ips": int(result["unique_source_ips"]),
                "source_ips": source_ips,
                "first_seen": result["first_seen"],
                "last_seen": result["last_seen"],
                "simulation_id": None,
            })
        except (KeyError, ValueError, TypeError):
            continue

    return events


# Dashboard timeline search

# ---------------------------------------



def search_failed_login_timeline(

    earliest="-60m",

    latest="now",

    span="5m",

):

    """Return failed SSH login counts grouped into time buckets."""



    search_query = (

        f'search index={SPLUNK_INDEX} sourcetype=linux_secure '

        '"Failed password" '

        f'earliest={earliest} latest={latest} '

        f'| bin _time span={span} '

        '| stats count as failed_attempts by _time '

        '| sort 0 _time '

        '| eval timestamp=strftime(_time, "%Y-%m-%d %H:%M:%S") '

        '| table timestamp failed_attempts'

    )



    results = _run_splunk_search(search_query)



    return [

        {

            "timestamp": result["timestamp"],

            "failed_attempts": int(result["failed_attempts"]),

        }

        for result in results

    ]





# ---------------------------------------

# Dashboard top targeted usernames

# ---------------------------------------




def search_top_targeted_usernames(
    earliest="-60m",
    latest="now",
    limit=10,
):
    """Return usernames most frequently targeted by failed SSH logins."""

    limit = int(limit)

    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")

    search_query = (
        f'search index={SPLUNK_INDEX} sourcetype=linux_secure '
        '"Failed password" '
        f'earliest={earliest} latest={latest} '
        r'| rex field=_raw "Failed password for '
        r'(?:invalid user )?(?<username>\S+) from '
        r'(?<src_ip>\d+\.\d+\.\d+\.\d+)" '
        '| where isnotnull(username) AND isnotnull(src_ip) '
        '| stats count as failed_attempts '
        'dc(src_ip) as unique_source_ips by username '
        '| sort 0 - failed_attempts '
        f'| head {limit}'
    )

    results = _run_splunk_search(search_query)

    return [
        {
            "username": result["username"],
            "failed_attempts": int(result["failed_attempts"]),
            "unique_source_ips": int(result["unique_source_ips"]),
        }
        for result in results
    ]

# ---------------------------------------

# Standalone testing

# ---------------------------------------



if __name__ == "__main__":



    print("\n--- Splunk Connection Test ---")

    print("Splunk host:", SPLUNK_HOST)

    print("Splunk index:", SPLUNK_INDEX)



    events = search_distributed_failed_logins(

        earliest="-60m",

        latest="now",

    )



    print("\n--- Distributed SSH Events ---")

    print("Grouped results:", len(events))



    for event in events:

        print(event)
