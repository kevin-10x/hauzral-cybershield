"""Opt-in, foreground, loopback-only CyberShield lab heartbeat client."""
import argparse
import getpass
import ipaddress
import json
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

VERSION = "0.6.0"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_api(value):
    parts = urlsplit(value)
    try:
        address = ipaddress.ip_address(parts.hostname or "")
        port = parts.port
    except ValueError:
        raise ValueError("Use a literal loopback address with a port") from None
    if (
        parts.scheme != "http" or not address.is_loopback or not port
        or parts.username or parts.password or parts.query or parts.fragment
        or parts.path not in ("", "/")
    ):
        raise ValueError("Only an explicit HTTP loopback API is supported in this lab build")
    host = f"[{address}]" if address.version == 6 else str(address)
    return f"http://{host}:{port}"


def platform_family():
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "other"


def post(base, path, payload, credential=None):
    # Never forward secrets to proxies or redirect destinations.
    base = local_api(base)
    if path not in ("enroll", "heartbeat", "events/batch"):
        raise ValueError("Unexpected agent protocol path")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if credential:
        headers["Authorization"] = "Agent " + credential
    request = Request(base + "/api/v1/agents/" + path, data=json.dumps(payload).encode(), headers=headers, method="POST")
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=10) as response:
            raw = response.read(4097)
            if len(raw) > 4096:
                raise RuntimeError("Response exceeded limit")
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise RuntimeError("Unexpected response")
            return result
    except HTTPError as error:
        # Do not print response payload, URL headers or tokens.
        raise RuntimeError(f"API rejected request (HTTP {error.code}). Stop; contact the operator.") from None
    except (URLError, TimeoutError, ValueError, OSError):
        raise RuntimeError("Local API unavailable or invalid response. Stop; contact the operator.") from None


def run(base, token, count, synthetic_events=False):
    enrollment = post(base, "enroll", {
        "enrollment_token": token, "consent": True, "platform": platform_family(), "agent_version": VERSION,
    })
    credential = enrollment.get("credential")
    agent_id = enrollment.get("agent_id")
    if not isinstance(credential, str) or not credential.startswith("csa_") or len(credential) != 47:
        raise RuntimeError("Invalid enrollment response; contact the operator")
    if not isinstance(agent_id, str):
        raise RuntimeError("Invalid enrollment response; contact the operator")
    print(f"Enrolled. Agent ID: {agent_id}. Credential retained only in memory.", flush=True)
    sequence = 1
    while count is None or sequence <= count:
        ack = post(base, "heartbeat", {"sequence": sequence}, credential)
        if ack.get("sequence") != sequence or ack.get("agent_id") != agent_id:
            raise RuntimeError("Unexpected heartbeat acknowledgement")
        print(f"Heartbeat {sequence} accepted.", flush=True)
        if synthetic_events and sequence == 1:
            # Fixed, invented demonstrations; no file, system, or network inspection.
            events = [
                {"event_id": str(uuid4()), "event_type": "authentication_test_passed"},
                {"event_id": str(uuid4()), "event_type": "integrity_test_failed"},
            ]
            result = post(base, "events/batch", {"synthetic": True, "events": events}, credential)
            if result.get("accepted") != len(events) or result.get("duplicates") != 0:
                raise RuntimeError("Unexpected event acknowledgement")
            print("Two synthetic test events accepted.", flush=True)
        sequence += 1
        if count is None or sequence <= count:
            time.sleep(30)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api",default="http://127.0.0.1:8000",help="Literal loopback address and port")
    parser.add_argument("--once",action="store_true",help="Enroll, send one heartbeat and exit")
    parser.add_argument("--synthetic-events",action="store_true",help="Send two explicitly synthetic demonstration events")
    args=parser.parse_args()
    try:
        base=local_api(args.api)
        if not sys.stdin.isatty():
            raise RuntimeError("Run interactively so consent and secret entry remain private")
        print("Lab only. Sends OS family, agent version and heartbeat sequence. No other host data.")
        if args.synthetic_events:
            print("Also sends exactly two invented demonstration event types; no actual logs or inspection.")
        print("No installation, background service or retained credential; revoke and reissue to restart.")
        if input("Type YES to consent on this authorized lab asset: ").strip()!="YES":
            print("Cancelled."); return 1
        token=getpass.getpass("Paste one-time enrollment token: ").strip()
        run(base,token,1 if args.once else None,synthetic_events=args.synthetic_events)
        return 0
    except KeyboardInterrupt:
        print("\nStopped. Ask the operator to revoke the credential before restarting.")
        return 0
    except (RuntimeError,ValueError) as error:
        print(str(error),file=sys.stderr); return 1


if __name__=="__main__":
    raise SystemExit(main())
