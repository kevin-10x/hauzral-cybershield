import httpx
import pytest
from fastapi import HTTPException

from app.services.billing import gateway


@pytest.fixture
def sandbox(monkeypatch):
    for k, v in {
        "SANDBOX": "1",
        "KEY": "key",
        "SECRET": "secret",
        "PASSKEY": "pass",
        "CALLBACK": "https://example.test/receipt",
    }.items():
        monkeypatch.setenv("CS_MPESA_" + k, v)
    return {
        "state": "pending",
        "checkout": "test123",
        "merchant": "test456",
        "gateway": "daraja-sandbox",
    }


@pytest.mark.parametrize(
    "body",
    [
        b'{"ResponseCode":0,"MerchantRequestID":"test456","CheckoutRequestID":"test123","ResultCode":1,"ResultCode":0}',
        b'{"ResponseCode":0,"MerchantRequestID":"test456","CheckoutRequestID":"test123","ResultCode":0}'
        + b" " * 16384,
        b"[]",
        b'{"ResponseCode":0}',
        b"not-json",
        b"[" * 2048 + b"]" * 2048,
    ],
)
def test_untrusted_query(monkeypatch, sandbox, body):
    def send(self, request, **kwargs):
        assert request.headers["accept-encoding"] == "identity"
        if request.method == "GET":
            return httpx.Response(200, json={"access_token": "abc"}, request=request)
        return httpx.Response(
            200, content=body, headers={"Content-Type": "application/json"}, request=request
        )

    monkeypatch.setattr(httpx.Client, "send", send)
    with pytest.raises(HTTPException) as err:
        gateway(sandbox, True)
    assert err.value.status_code == 502
    assert sandbox["state"] == "pending"


def test_no_redirect(monkeypatch, sandbox):
    calls = []

    def send(self, request, **kwargs):
        calls.append(request.method)
        return httpx.Response(302, headers={"Location": "https://example.test"}, request=request)

    monkeypatch.setattr(httpx.Client, "send", send)
    with pytest.raises(HTTPException):
        gateway(sandbox, True)
    assert calls == ["GET"]
