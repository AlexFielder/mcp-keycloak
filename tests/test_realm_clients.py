"""Tests-first: per-realm credentials (config parsing, token routing, realm listing)."""
import json

import httpx
import pytest

from src.common.config import parse_realm_clients
from src.tools import realm_tools
from src.tools.keycloak_client import KeycloakClient

SERVER = "https://kc.example.test"
STAGE_FILE = "C:/fake/stage.xml"

pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def _no_seq(monkeypatch):
    monkeypatch.delenv("SEQ_API_KEY", raising=False)
    monkeypatch.delenv("SEQ_API_KEY_FILE", raising=False)


class Recorder:
    """MockTransport handler that records requests and issues numbered tokens."""

    def __init__(self, admin_status=None, admin_body=None):
        self.requests = []  # non-Seq requests only
        self.token_counts = {}
        self.admin_status = admin_status  # callable(request) -> status or None
        self.admin_body = admin_body or (lambda req: {"ok": True})

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "seq.afautomations.co.uk":
            return httpx.Response(201)
        self.requests.append(request)
        if request.url.path.endswith("/protocol/openid-connect/token"):
            realm = request.url.path.split("/")[2]
            n = self.token_counts.get(realm, 0) + 1
            self.token_counts[realm] = n
            return httpx.Response(200, json={"access_token": f"tok-{realm}-{n}"})
        status = 200
        if callable(self.admin_status):
            status = self.admin_status(request) or 200
        if status != 200:
            return httpx.Response(status, json={"error": "x"})
        return httpx.Response(200, json=self.admin_body(request))

    @property
    def token_requests(self):
        return [r for r in self.requests if r.url.path.endswith("/protocol/openid-connect/token")]

    @property
    def admin_requests(self):
        return [r for r in self.requests if "/admin/" in r.url.path]

    def tokens_for(self, realm):
        return [
            r
            for r in self.token_requests
            if r.url.path == f"/realms/{realm}/protocol/openid-connect/token"
        ]


def make_client(rec, *, realm_name="home", realm_clients="default", loader=None):
    if realm_clients == "default":
        realm_clients = {"stage": {"client_id": "claude-mcp-stage", "secret_file": STAGE_FILE}}
    if loader is None:
        loader = lambda path: "fake-secret-stage"  # noqa: E731
    return KeycloakClient(
        server_url=SERVER,
        realm_name=realm_name,
        client_id="claude-mcp",
        client_secret="fake-default",
        realm_clients=realm_clients,
        secret_loader=loader,
        transport=httpx.MockTransport(rec.handler),
    )


# ---------------------------------------------------------------- parse_realm_clients


def test_parse_none_returns_empty():
    assert parse_realm_clients(None) == {}


@pytest.mark.parametrize("raw", ["", "   ", "\n\t"])
def test_parse_blank_returns_empty(raw):
    assert parse_realm_clients(raw) == {}


def test_parse_valid_returns_realm_mapping():
    raw = json.dumps(
        {
            "stage": {"client_id": "c1", "secret_file": "C:\\fake\\a.xml"},
            "prod": {"client_id": "c2", "secret_file": "C:\\fake\\b.xml"},
        }
    )
    assert parse_realm_clients(raw) == {
        "stage": {"client_id": "c1", "secret_file": "C:\\fake\\a.xml"},
        "prod": {"client_id": "c2", "secret_file": "C:\\fake\\b.xml"},
    }


def test_parse_invalid_json_raises_without_echoing_input():
    with pytest.raises(ValueError) as ei:
        parse_realm_clients("{not json fake-should-not-echo")
    assert "fake-should-not-echo" not in str(ei.value)


@pytest.mark.parametrize("raw", ["[]", '"text"', "42", "null"])
def test_parse_non_object_raises(raw):
    with pytest.raises(ValueError):
        parse_realm_clients(raw)


@pytest.mark.parametrize("entry", ["a string", 5, ["x"], None])
def test_parse_entry_not_object_raises(entry):
    with pytest.raises(ValueError):
        parse_realm_clients(json.dumps({"r": entry}))


@pytest.mark.parametrize(
    "entry",
    [
        {"secret_file": "f.xml"},
        {"client_id": "x"},
        {"client_id": "", "secret_file": "f.xml"},
        {"client_id": "x", "secret_file": ""},
        {},
    ],
)
def test_parse_missing_or_empty_field_raises(entry):
    with pytest.raises(ValueError):
        parse_realm_clients(json.dumps({"r": entry}))


def test_parse_error_does_not_echo_secret_like_input():
    raw = json.dumps({"r": {"client_id": "x", "secret": "fake-should-not-echo"}})
    with pytest.raises(ValueError) as ei:
        parse_realm_clients(raw)
    assert "fake-should-not-echo" not in str(ei.value)


# ---------------------------------------------------------------- token routing


async def test_default_realm_none_uses_default_credential():
    rec = Recorder()
    c = make_client(rec)
    await c._make_request("GET", "/users")
    tok = rec.tokens_for("home")
    assert len(tok) == 1
    assert tok[0].method == "POST"
    assert str(tok[0].url) == f"{SERVER}/realms/home/protocol/openid-connect/token"
    form = dict(httpx.QueryParams(tok[0].content.decode()))
    assert form == {
        "grant_type": "client_credentials",
        "client_id": "claude-mcp",
        "client_secret": "fake-default",
    }
    admin = rec.admin_requests
    assert len(admin) == 1
    assert str(admin[0].url) == f"{SERVER}/admin/realms/home/users"
    assert admin[0].headers["Authorization"] == "Bearer tok-home-1"


async def test_default_realm_explicit_name_uses_default_credential():
    rec = Recorder()
    c = make_client(rec)
    await c._make_request("GET", "/users", realm="home")
    assert len(rec.tokens_for("home")) == 1
    assert rec.tokens_for("stage") == []
    assert rec.admin_requests[0].headers["Authorization"] == "Bearer tok-home-1"


async def test_extra_realm_uses_its_own_credential_and_token():
    rec = Recorder()
    c = make_client(rec)
    await c._make_request("GET", "/users", realm="stage")
    tok = rec.tokens_for("stage")
    assert len(tok) == 1
    form = dict(httpx.QueryParams(tok[0].content.decode()))
    assert form == {
        "grant_type": "client_credentials",
        "client_id": "claude-mcp-stage",
        "client_secret": "fake-secret-stage",
    }
    assert rec.tokens_for("home") == []
    admin = rec.admin_requests
    assert len(admin) == 1
    assert str(admin[0].url) == f"{SERVER}/admin/realms/stage/users"
    assert admin[0].headers["Authorization"] == "Bearer tok-stage-1"


async def test_stage_request_never_sends_home_token():
    rec = Recorder()
    c = make_client(rec)
    await c._make_request("GET", "/users")
    await c._make_request("GET", "/users", realm="stage")
    stage_admin = [r for r in rec.admin_requests if "/admin/realms/stage" in r.url.path]
    assert stage_admin
    assert all(r.headers["Authorization"] == "Bearer tok-stage-1" for r in stage_admin)


async def test_tokens_cached_per_realm_for_repeat_calls():
    rec = Recorder()
    c = make_client(rec)
    await c._make_request("GET", "/a", realm="stage")
    await c._make_request("GET", "/b", realm="stage")
    assert len(rec.tokens_for("stage")) == 1
    assert len(rec.admin_requests) == 2


async def test_alternating_realms_fetch_each_token_once():
    rec = Recorder()
    c = make_client(rec)
    await c._make_request("GET", "/a", realm="home")
    await c._make_request("GET", "/a", realm="stage")
    await c._make_request("GET", "/b", realm="home")
    await c._make_request("GET", "/b", realm="stage")
    assert len(rec.tokens_for("home")) == 1
    assert len(rec.tokens_for("stage")) == 1
    assert len(rec.admin_requests) == 4


async def test_secret_loader_not_called_at_construction():
    calls = []
    rec = Recorder()
    make_client(rec, loader=lambda p: calls.append(p) or "fake-secret-stage")
    assert calls == []


async def test_secret_loader_not_called_for_default_realm_only_use():
    calls = []
    rec = Recorder()
    c = make_client(rec, loader=lambda p: calls.append(p) or "fake-secret-stage")
    await c._make_request("GET", "/users")
    assert calls == []


async def test_secret_loader_called_once_per_realm_with_secret_file():
    calls = []
    rec = Recorder()
    c = make_client(rec, loader=lambda p: calls.append(p) or "fake-secret-stage")
    await c._make_request("GET", "/a", realm="stage")
    await c._make_request("GET", "/b", realm="stage")
    await c._make_request("GET", "/c", realm="stage")
    assert calls == [STAGE_FILE]


async def test_secret_loader_failure_propagates_and_no_admin_call():
    def boom(path):
        raise RuntimeError("cannot read secret file")

    rec = Recorder()
    c = make_client(rec, loader=boom)
    with pytest.raises(RuntimeError, match="cannot read secret file"):
        await c._make_request("GET", "/users", realm="stage")
    assert rec.admin_requests == []
    assert rec.tokens_for("stage") == []


async def test_401_refreshes_only_that_realms_token_and_retries_once():
    state = {"stage_admin_calls": 0}

    def status(req):
        if "/admin/realms/stage" in req.url.path:
            state["stage_admin_calls"] += 1
            return 401 if state["stage_admin_calls"] == 1 else 200
        return 200

    rec = Recorder(admin_status=status)
    c = make_client(rec)
    await c._make_request("GET", "/home-thing")  # fetches the home token
    await c._make_request("GET", "/users", realm="stage")
    assert len(rec.tokens_for("stage")) == 2
    assert len(rec.tokens_for("home")) == 1
    stage_admin = [r for r in rec.admin_requests if "/admin/realms/stage" in r.url.path]
    assert len(stage_admin) == 2
    assert stage_admin[0].headers["Authorization"] == "Bearer tok-stage-1"
    assert stage_admin[1].headers["Authorization"] == "Bearer tok-stage-2"


async def test_401_retry_happens_only_once():
    rec = Recorder(admin_status=lambda req: 401)
    c = make_client(rec)
    with pytest.raises(httpx.HTTPStatusError):
        await c._make_request("GET", "/users", realm="stage")
    assert len(rec.admin_requests) == 2
    assert len(rec.tokens_for("stage")) == 2


async def test_unknown_realm_raises_value_error_and_makes_no_http_request():
    rec = Recorder()
    c = make_client(rec)
    with pytest.raises(ValueError) as ei:
        await c._make_request("GET", "/users", realm="other")
    assert "other" in str(ei.value)
    assert rec.requests == []


async def test_master_default_realm_can_cross_realms_with_master_token():
    rec = Recorder()
    c = make_client(rec, realm_name="master", realm_clients={})
    await c._make_request("GET", "/users", realm="other")
    assert len(rec.tokens_for("master")) == 1
    assert rec.tokens_for("other") == []
    admin = rec.admin_requests
    assert len(admin) == 1
    assert str(admin[0].url) == f"{SERVER}/admin/realms/other/users"
    assert admin[0].headers["Authorization"] == "Bearer tok-master-1"


async def test_skip_realm_uses_default_realm_token():
    rec = Recorder(admin_body=lambda req: [{"realm": "home"}])
    c = make_client(rec)
    result = await c._make_request("GET", "/realms", skip_realm=True)
    assert result == [{"realm": "home"}]
    assert len(rec.tokens_for("home")) == 1
    assert rec.tokens_for("stage") == []
    admin = rec.admin_requests
    assert str(admin[0].url) == f"{SERVER}/admin/realms"
    assert admin[0].headers["Authorization"] == "Bearer tok-home-1"


async def test_errors_do_not_contain_client_secrets():
    rec = Recorder(admin_status=lambda req: 500)
    c = make_client(rec)
    messages = []
    for realm in (None, "stage", "other"):
        try:
            await c._make_request("GET", "/users", realm=realm)
        except Exception as e:  # noqa: BLE001 - inspecting every error text
            messages.append(f"{e!r} {e}")
    assert messages
    for m in messages:
        assert "fake-default" not in m
        assert "fake-secret-stage" not in m


async def test_failed_loader_error_does_not_contain_secret():
    def boom(path):
        raise RuntimeError("cannot read secret file")

    rec = Recorder()
    c = make_client(rec, loader=boom)
    with pytest.raises(RuntimeError) as ei:
        await c._make_request("GET", "/users", realm="stage")
    assert "fake-secret-stage" not in str(ei.value)
    assert "fake-default" not in str(ei.value)


# ---------------------------------------------------------------- get_accessible_realms


def _realm_list_by_token(req):
    if "tok-stage" in req.headers["Authorization"]:
        return [{"realm": "stage"}]
    return [{"realm": "home"}]


async def test_accessible_realms_unions_default_and_extra_credentials(monkeypatch):
    rec = Recorder(admin_body=_realm_list_by_token)
    monkeypatch.setattr(realm_tools, "client", make_client(rec))
    result = await realm_tools.get_accessible_realms()
    assert sorted(r["realm"] for r in result) == ["home", "stage"]
    assert len(rec.tokens_for("home")) == 1
    assert len(rec.tokens_for("stage")) == 1


async def test_accessible_realms_deduplicates_by_realm_name(monkeypatch):
    rec = Recorder(admin_body=lambda req: [{"realm": "home"}])
    monkeypatch.setattr(realm_tools, "client", make_client(rec))
    result = await realm_tools.get_accessible_realms()
    assert [r["realm"] for r in result] == ["home"]


async def test_accessible_realms_with_no_extra_realms_returns_default_only(monkeypatch):
    rec = Recorder(admin_body=lambda req: [{"realm": "home"}])
    monkeypatch.setattr(realm_tools, "client", make_client(rec, realm_clients={}))
    result = await realm_tools.get_accessible_realms()
    assert [r["realm"] for r in result] == ["home"]
    assert rec.tokens_for("stage") == []
