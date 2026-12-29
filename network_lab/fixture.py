"""Consent-only loopback client: three invented network metadata fixtures."""

import argparse
import getpass
import ipaddress
import json
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_api(value):
    parts = urlsplit(value)
    try:
        address = ipaddress.ip_address(parts.hostname or "")
        port = parts.port
    except ValueError:
        raise ValueError("Use a literal loopback API address and port") from None
    if (
        parts.scheme != "http"
        or not address.is_loopback
        or not port
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
        or parts.path not in ("", "/")
    ):
        raise ValueError("Only an explicit HTTP loopback API is supported")
    host = f"[{address}]" if address.version == 6 else str(address)
    return f"http://{host}:{port}"


def fixture_batch():
    # Fixed invented values: no device, socket, file, packet or log inspection.
    return {
        "synthetic": True,
        "events": [
            {
                "event_id": str(uuid4()),
                "event_type": kind,
                "transport": transport,
                "direction": direction,
                "sample_count": samples,
            }
            for kind, transport, direction, samples in (
                ("flow_sample", "tcp", "egress", 4),
                ("dns_sample", "udp", "egress", 3),
                ("policy_test_failed", "icmp", "ingress", 2),
            )
        ],
    }


def submit(base, credential, batch):
    base = local_api(base)
    if not isinstance(credential, str) or not re.fullmatch(r"csn_[A-Za-z0-9_-]{43}", credential):
        raise ValueError("Invalid network source credential format")
    request = Request(
        base + "/api/v1/network-sources/events/batch",
        data=json.dumps(batch).encode(),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": "Network " + credential,
        },
        method="POST",
    )
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=10) as response:
            raw = response.read(4097)
            if len(raw) > 4096:
                raise RuntimeError("Response exceeded limit")
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise RuntimeError("Unexpected acknowledgement")
            return result
    except HTTPError as error:
        raise RuntimeError(
            f"API rejected submission (HTTP {error.code}). Contact the operator."
        ) from None
    except (URLError, OSError, ValueError):
        raise RuntimeError("Local API unavailable or invalid response; stop.") from None


def run(base, credential):
    # Retry once with identical IDs intentionally to demonstrate idempotency.
    batch = fixture_batch()
    first = submit(base, credential, batch)
    if first.get("accepted") != 3 or first.get("duplicates") != 0:
        raise RuntimeError("Unexpected initial acknowledgement")
    second = submit(base, credential, batch)
    if second.get("accepted") != 0 or second.get("duplicates") != 3:
        raise RuntimeError("Unexpected deduplication acknowledgement")
    print("Three synthetic network records accepted; retry deduplicated all three.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--api", default="http://127.0.0.1:8000", help="Explicit literal loopback API and port"
    )
    args = parser.parse_args()
    try:
        base = local_api(args.api)
        if not sys.stdin.isatty():
            raise RuntimeError(
                "Use an interactive terminal for consent and hidden credential entry"
            )
        print(
            "Local lab only. Sends three invented metadata records, then repeats those same IDs. "
            "No packets or network inspection."
        )
        if input("Type YES to confirm authorized synthetic fixture testing: ").strip() != "YES":
            print("Cancelled.")
            return 1
        credential = getpass.getpass("Paste network source credential: ").strip()
        run(base, credential)
        print("Done. Ask the administrator to revoke the source when testing ends.")
        return 0
    except KeyboardInterrupt:
        print("\nStopped. Ask the administrator to revoke the source.")
        return 1
    except (RuntimeError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
