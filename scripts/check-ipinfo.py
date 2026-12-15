"""Opt-in live contract check: a single public fixture, no retries or redirects."""
import base64
import json
import os
import sys
from http.client import HTTPSConnection, HTTPException


def check(path, batch):
    ip = "8.8.8.8"
    auth = base64.b64encode((os.environ["IPINFO_TOKEN"] + ":").encode()).decode()
    conn = HTTPSConnection("api.ipinfo.io", timeout=10)
    try:
        conn.request(
            "POST" if batch else "GET",
            path,
            json.dumps([ip]) if batch else None,
            {"Authorization": "Basic " + auth, "Content-Type": "application/json"},
        )
        response = conn.getresponse()
        if response.status != 200:
            sys.exit(f"{path}: HTTP {response.status}")
        data = json.loads(response.read(1024 * 1024))
        record = data[ip] if batch else data
        if record["ip"] != ip or record.get("error") or record.get("bogon"):
            sys.exit(f"{path}: unexpected record")
        if plan == "lite":
            asn, country = record["asn"], record["country_code"]
        else:
            asn, country = record["as"]["asn"], record["geo"]["country_code"]
        if not isinstance(asn, str) or not asn.startswith("AS") or len(country) != 2:
            sys.exit(f"{path}: unexpected ASN or country")
        print(f"{path}: OK")
    except (KeyError, ValueError, TypeError, AttributeError, OSError, HTTPException):
        sys.exit(f"{path}: transport or schema failure")
    finally:
        conn.close()


if __name__ == "__main__":
    plan = os.environ.get("IPINFO_PLAN", "lite")
    if plan not in ("lite", "core", "plus", "max") or not os.environ.get("IPINFO_TOKEN"):
        sys.exit("Set IPINFO_PLAN and IPINFO_TOKEN for this subscription")
    check("/lite/8.8.8.8" if plan == "lite" else "/lookup/8.8.8.8", False)
    check("/batch/lite" if plan == "lite" else "/batch", True)
