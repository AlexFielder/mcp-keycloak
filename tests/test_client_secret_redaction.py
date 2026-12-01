"""Tests-first: client secrets never leave the client tools."""
import copy
import json

import pytest

from src.tools import client_tools
from src.tools.client_tools import redact_client

pytestmark = pytest.mark.asyncio

ENV = "KEYCLOAK_MCP_ALLOW_SECRET_TOOLS"


def leaky_rep(cid="c1", client_id="app"):
    return {
        "id": cid,
        "clientId": client_id,
        "secret": "fake-leak",
        "attributes": {
            "client.secret.rotated": "fake-leak2",
            "client.secret.creation.time": "1700000000",
            "pkce.code.challenge.method": "S256",
        },
    }


class FakeRequest:
    def __init__(self, response):
        self.response = response
        self.calls = []

    async def __call__(self, method, endpoint, data=None, params=None, skip_realm=False, realm=None):
        self.calls.append((method, endpoint, realm))
        return copy.deepcopy(self.response)


# ---------------------------------------------------------------- redact_client


def test_redact_removes_secret_key():
    out = redact_client({"id": "1", "secret": "fake-leak"})
    assert "secret" not in out
    assert out["id"] == "1"


def test_redact_removes_client_secret_prefixed_attributes_only():
    out = redact_client(leaky_rep())
    attrs = out["attributes"]
    assert "client.secret.rotated" not in attrs
    assert "client.secret.creation.time" not in attrs
    assert attrs["pkce.code.challenge.method"] == "S256"
    assert "fake-leak" not in json.dumps(out)


def test_redact_does_not_mutate_input():
    rep = leaky_rep()
    snapshot = copy.deepcopy(rep)
    redact_client(rep)
    assert rep == snapshot


def test_redact_rep_without_secret_or_attributes_is_equal():
    rep = {"id": "1", "clientId": "app", "enabled": True}
    assert redact_client(rep) == rep


def test_redact_keeps_other_keys():
    rep = leaky_rep()
    rep["enabled"] = True
    out = redact_client(rep)
    assert out["clientId"] == "app"
    assert out["enabled"] is True


# ---------------------------------------------------------------- tools redact


async def test_list_clients_redacts_every_client(monkeypatch):
    fake = FakeRequest([leaky_rep("1", "a"), leaky_rep("2", "b")])
    monkeypatch.setattr(client_tools.client, "_make_request", fake)
    result = await client_tools.list_clients()
    assert len(result) == 2
    assert "fake-leak" not in json.dumps(result)
    assert all(r["attributes"]["pkce.code.challenge.method"] == "S256" for r in result)


async def test_get_client_redacts(monkeypatch):
    fake = FakeRequest(leaky_rep())
    monkeypatch.setattr(client_tools.client, "_make_request", fake)
    result = await client_tools.get_client("c1", realm="stage")
    assert "fake-leak" not in json.dumps(result)
    assert result["attributes"]["pkce.code.challenge.method"] == "S256"
    assert result["clientId"] == "app"


async def test_get_client_by_clientid_redacts(monkeypatch):
    fake = FakeRequest([leaky_rep("1", "other"), leaky_rep("2", "app")])
    monkeypatch.setattr(client_tools.client, "_make_request", fake)
    result = await client_tools.get_client_by_clientid("app", realm="stage")
    assert result["id"] == "2"
    assert "fake-leak" not in json.dumps(result)
    assert result["attributes"]["pkce.code.challenge.method"] == "S256"


# ---------------------------------------------------------------- secret tools gate


@pytest.mark.parametrize("value", [None, "", "0", "true", "yes", " 1", "1 "])
async def test_get_client_secret_refused_unless_env_is_exactly_1(monkeypatch, value):
    if value is None:
        monkeypatch.delenv(ENV, raising=False)
    else:
        monkeypatch.setenv(ENV, value)
    fake = FakeRequest({"value": "fake-leak"})
    monkeypatch.setattr(client_tools.client, "_make_request", fake)
    with pytest.raises(PermissionError):
        await client_tools.get_client_secret("c1", realm="stage")
    assert fake.calls == []


@pytest.mark.parametrize("value", [None, "", "0", "true"])
async def test_regenerate_client_secret_refused_unless_env_is_1(monkeypatch, value):
    if value is None:
        monkeypatch.delenv(ENV, raising=False)
    else:
        monkeypatch.setenv(ENV, value)
    fake = FakeRequest({"value": "fake-leak"})
    monkeypatch.setattr(client_tools.client, "_make_request", fake)
    with pytest.raises(PermissionError):
        await client_tools.regenerate_client_secret("c1", realm="stage")
    assert fake.calls == []


async def test_get_client_secret_allowed_with_env_1(monkeypatch):
    monkeypatch.setenv(ENV, "1")
    fake = FakeRequest({"type": "secret", "value": "fake-leak"})
    monkeypatch.setattr(client_tools.client, "_make_request", fake)
    result = await client_tools.get_client_secret("c1", realm="stage")
    assert fake.calls == [("GET", "/clients/c1/client-secret", "stage")]
    assert result["value"] == "fake-leak"


async def test_regenerate_client_secret_allowed_with_env_1(monkeypatch):
    monkeypatch.setenv(ENV, "1")
    fake = FakeRequest({"type": "secret", "value": "fake-new"})
    monkeypatch.setattr(client_tools.client, "_make_request", fake)
    result = await client_tools.regenerate_client_secret("c1", realm="stage")
    assert fake.calls == [("POST", "/clients/c1/client-secret", "stage")]
    assert result["value"] == "fake-new"


async def test_secret_gate_is_read_at_call_time(monkeypatch):
    fake = FakeRequest({"value": "fake-leak"})
    monkeypatch.setattr(client_tools.client, "_make_request", fake)
    monkeypatch.delenv(ENV, raising=False)
    with pytest.raises(PermissionError):
        await client_tools.get_client_secret("c1")
    monkeypatch.setenv(ENV, "1")
    await client_tools.get_client_secret("c1")
    assert len(fake.calls) == 1
