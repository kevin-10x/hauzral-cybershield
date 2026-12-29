"""No production gateway. Status comes from authenticated queries, never callbacks."""

import json
import os
import re
from base64 import b64encode
from datetime import datetime, timedelta
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import httpx
from fastapi import HTTPException

from app.core.security import now

PRICES = {"team": 2500, "enterprise": 9500}
HOST = "https://sandbox.safaricom.co.ke"


def mode():
    return "daraja-sandbox" if os.getenv("CS_MPESA_SANDBOX") == "1" else "simulation"


def unique_object(entries):
    result = {}
    for k, v in entries:
        if k in result:
            raise ValueError("Duplicate provider field")
        result[k] = v
    return result


def provider_json(client, method, path, **kwargs):
    # Limit bytes before parsing. Disallow compressed and ambiguous responses.
    with client.stream(method, path, **kwargs) as response:
        response.raise_for_status()
        if (
            response.headers.get("content-encoding", "identity").lower() != "identity"
            or response.headers.get("content-type", "").split(";")[0].strip().lower()
            != "application/json"
        ):
            raise ValueError
        raw = bytearray()
        for chunk in response.iter_bytes():
            if len(raw) + len(chunk) > 16384:
                raise ValueError
            raw.extend(chunk)
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        if not isinstance(result, dict):
            raise ValueError
        return result


def gateway(invoice, query=False):
    if mode() != "daraja-sandbox":
        raise HTTPException(503, "Sandbox disabled")
    try:
        key, secret, passkey, callback = [
            os.environ["CS_MPESA_" + k] for k in ("KEY", "SECRET", "PASSKEY", "CALLBACK")
        ]
        url = urlsplit(callback)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.fragment
            or url.query
            or any(c.isspace() for c in callback)
            or url.port not in (None, 443)
            or not all((key, secret, passkey))
        ):
            raise ValueError
        if query and (
            invoice.get("gateway", "daraja-sandbox") != "daraja-sandbox"
            or invoice.get("state") != "pending"
        ):
            raise ValueError
        if not query and invoice["kes"] not in PRICES.values():
            raise ValueError
        stamp = datetime.now(ZoneInfo("Africa/Nairobi")).strftime("%Y%m%d%H%M%S")
        short = "174379"
        payload = dict(
            BusinessShortCode=short,
            Timestamp=stamp,
            Password=b64encode((short + passkey + stamp).encode()).decode(),
        )
        if query:
            path = "/mpesa/stkpushquery/v1/query"
            payload.update(CheckoutRequestID=invoice["checkout"])
        else:
            path = "/mpesa/stkpush/v1/processrequest"
            payload.update(
                TransactionType="CustomerPayBillOnline",
                Amount=invoice["kes"],
                PartyA="254708374149",
                PartyB=short,
                PhoneNumber="254708374149",
                CallBackURL=callback,
                AccountReference=invoice["reference"],
                TransactionDesc="Lab plan",
            )
        with httpx.Client(
            base_url=HOST,
            timeout=4,
            trust_env=False,
            follow_redirects=False,
            headers={"Accept-Encoding": "identity", "Accept": "application/json"},
        ) as client:
            token = provider_json(
                client,
                "GET",
                "/oauth/v1/generate?grant_type=client_credentials",
                auth=(key, secret),
            )["access_token"]
            if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,2048}", token):
                raise ValueError
            res = provider_json(
                client, "POST", path, json=payload, headers={"Authorization": "Bearer " + token}
            )
        if str(res["ResponseCode"]) != "0":
            raise ValueError
        checkout = res["CheckoutRequestID"]
        merchant = res["MerchantRequestID"]
        if not all(re.fullmatch("[a-zA-Z0-9_-]{4,100}", x) for x in (checkout, merchant)):
            raise ValueError
        if not query:
            return dict(checkout=checkout, merchant=merchant, state="pending")
        if checkout != invoice["checkout"] or merchant != invoice["merchant"]:
            raise ValueError
        code = str(res["ResultCode"])
        if code == "0":
            return activate()
        if code in {"1", "1032", "1037", "2001"}:
            return dict(state="failed")
        raise ValueError
    except (httpx.HTTPError, ValueError, KeyError, TypeError, RecursionError):
        raise HTTPException(502, "Sandbox unavailable or payment unverified") from None


def activate():
    return dict(state="active", expires=(now() + timedelta(days=30)).isoformat())


def active(d):
    return d.get("state") == "active" and datetime.fromisoformat(d["expires"]) > now()


def entitled(d, environment):
    # Neither simulation nor Daraja sandbox is evidence of a live settlement.
    return (
        environment in {"development", "test"}
        and d.get("kind") == "billing"
        and d.get("gateway") == mode()
        and d.get("plan") in PRICES
        and d.get("kes") == PRICES[d["plan"]]
        and active(d)
    )


def options(d, role):
    if role != "owner":
        return []
    if d["state"] in ("dispatching", "uncertain"):
        return ["close_unverified"] if now() >= datetime.fromisoformat(d["review_after"]) else []
    if d["state"] == "pending":
        if d["gateway"] == "simulation":
            return ["cancel", "simulate_success"] if mode() == "simulation" else ["cancel"]
        # Closing a local record cannot cancel a provider request.
        return ["check_payment"] if d["gateway"] == mode() == "daraja-sandbox" else []
    return ["cancel"] if active(d) else []


def purchase(plan, rows, rid):
    if plan not in PRICES:
        raise HTTPException(422, "Unknown plan")
    if any(
        r.data["kind"] == "billing"
        and (active(r.data) or r.data["state"] in ("pending", "dispatching", "uncertain"))
        for r in rows
    ):
        raise HTTPException(409, "Existing subscription or checkout")
    d = dict(
        kind="billing",
        state="pending",
        gateway=mode(),
        plan=plan,
        kes=PRICES[plan],
        reference=rid.hex[:12],
    )
    if mode() == "daraja-sandbox":
        d.update(state="dispatching", review_after=(now() + timedelta(minutes=5)).isoformat())
    return d
