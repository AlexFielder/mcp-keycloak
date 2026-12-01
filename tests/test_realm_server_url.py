"""Tests-first: per-realm server_url (config parsing, token and admin routing, realm listing)."""
import json

import httpx
import pytest

from src.common.config import parse_realm_clients
from src.tools import realm_tools
from src.tools.keycloak_client import KeycloakClient

DEFAULT_SERVER = "https://kc.example.test"
PROD_SERVER = "https://kc2.example.test"
PROD_FILE = "C:/fake/prod.xml"
STAGE_FILE = "C:/fake/stage.xml"
DEFAULT_HOST = "kc.example.test"
PROD_HOST = "kc2.example.test"


@pytest.fixture(autouse=True)
def _no_seq(monkeypatch):
    monkeypatch.delenv("SEQ_API_KEY", raising=False)
    monkeypatch.delenv("SEQ_API_KEY_FILE", raising=False)


class Recorder:
    """MockTransport handler that records non-Seq requests and issues numbered tokens."""

    def __init__(self, admin_status=None, admin_body=None):
        self.requests = []
        self.token_counts = {}
        self.admin_status = admin_status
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

    def to_host(self, host):
        return [r for r in self.requests if r.url.host == host]


def make_client(rec, *, loader=None):
    realm_clients = {
        "prod": {
            "client_id": "claude-mcp-prod",
            "secret_file": PROD_FILE,
            "server_url": PROD_SERVER,
        },
        "stage": {"client_id": "claude-mcp-stage", "secret_file": STAGE_FILE},
    }
    secrets = {PROD_FILE: "fake-secret-prod", STAGE_FILE: "fake-secret-stage"}
    return KeycloakClient(
        server_url=DEFAULT_SERVER,
        realm_name="home",
        client_id="claude-mcp",
        client_secret="fake-default",
        realm_clients=realm_clients,
        secret_loader=loader or (lambda path: secrets[path]),
        transport=httpx.MockTransport(rec.handler),
    )


def form_of(request):
    return dict(httpx.QueryParams(request.content.decode()))


# ---------------------------------------------------------------- parse_realm_clients


def test_parse_server_url_is_returned_in_entry():
    raw = json.dumps(
        {"prod": {"client_id": "c", "secret_file": "f.xml", "server_url": PROD_SERVER}}
    )
    assert parse_realm_clients(raw) == {
        "prod": {"client_id": "c", "secret_file": "f.xml", "server_url": PROD_SERVER}
    }


@pytest.mark.parametrize(
    "given",
    ["https://kc2.example.test/", "https://kc2.example.test///"],
)
def test_parse_server_url_trailing_slashes_stripped(given):
    raw = json.dumps(
        {"prod": {"client_id": "c", "secret_file": "f.xml", "server_url": given}}
    )
    assert parse_realm_clients(raw)["prod"]["server_url"] == PROD_SERVER


def test_parse_server_url_with_path_keeps_path_and_strips_trailing_slash():
    raw = json.dumps(
        {
            "prod": {
                "client_id": "c",
                "secret_file": "f.xml",
                "server_url": "https://kc2.example.test/auth/",
            }
        }
    )
    assert parse_realm_clients(raw)["prod"]["server_url"] == "https://kc2.example.test/auth"


def test_parse_without_server_url_has_exactly_client_id_and_secret_file():
    raw = json.dumps({"stage": {"client_id": "c", "secret_file": "f.xml"}})
    entry = parse_realm_clients(raw)["stage"]
    assert set(entry) == {"client_id", "secret_file"}
    assert "server_url" not in entry


def test_parse_mixed_entries_only_the_one_with_server_url_carries_it():
    raw = json.dumps(
        {
            "prod": {"client_id": "c1", "secret_file": "a.xml", "server_url": PROD_SERVER},
            "stage": {"client_id": "c2", "secret_file": "b.xml"},
        }
    )
    result = parse_realm_clients(raw)
    assert result["prod"]["server_url"] == PROD_SERVER
    assert set(result["stage"]) == {"client_id", "secret_file"}


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        5,
        None,
        True,
        ["https://kc2.example.test"],
        "http://kc2.example.test",
        "kc2.example.test",
        "ftp://kc2.example.test",
    ],
)
def test_parse_invalid_server_url_raises_naming_the_realm(bad):
    raw = json.dumps(
        {"prod": {"client_id": "c", "secret_file": "f.xml", "server_url": bad}}
    )
    with pytest.raises(ValueError) as ei:
        parse_realm_clients(raw)
    assert "prod" in str(ei.value)


def test_parse_invalid_server_url_error_does_not_echo_the_url():
    raw = json.dumps(
        {
            "prod": {
                "client_id": "c",
                "secret_file": "f.xml",
                "server_url": "http://fake-should-not-echo.example.test",
            }
        }
    )
    with pytest.raises(ValueError) as ei:
        parse_realm_clients(raw)
    assert "fake-should-not-echo" not in str(ei.value)


# ---------------------------------------------------------------- KeycloakClient routing


@pytest.mark.asyncio
async def test_prod_token_and_admin_call_go_to_its_own_server():
    rec = Recorder()
    c = make_client(rec)
    await c._make_request("GET", "/users/count", realm="prod")
    tok = rec.tokens_for("prod")
    assert len(tok) == 1
    assert tok[0].method == "POST"
    assert str(tok[0].url) == f"{PROD_SERVER}/realms/prod/protocol/openid-connect/token"
    assert form_of(tok[0]) == {
        "grant_type": "client_credentials",
        "client_id": "claude-mcp-prod",
        "client_secret": "fake-secret-prod",
    }
    admin = rec.admin_requests
    assert len(admin) == 1
    assert str(admin[0].url) == f"{PROD_SERVER}/admin/realms/prod/users/count"
    assert admin[0].headers["Authorization"] == "Bearer tok-prod-1"


@pytest.mark.asyncio
async def test_prod_requests_never_reach_default_host():
    rec = Recorder()
    c = make_client(rec)
    await c._make_request("GET", "/users/count", realm="prod")
    await c._make_request("GET", "/users/count", realm="prod")
    assert rec.requests
    assert all(r.url.host == PROD_HOST for r in rec.requests)
    assert rec.to_host(DEFAULT_HOST) == []


@pytest.mark.asyncio
async def test_prod_secret_absent_from_every_request_to_default_host():
    rec = Recorder()
    c = make_client(rec)
    await c._make_request("GET", "/users")  # home
    await c._make_request("GET", "/users", realm="stage")
    await c._make_request("GET", "/users", realm="prod")
    to_default = rec.to_host(DEFAULT_HOST)
    assert to_default  # home and stage traffic did go to the default host
    for r in to_default:
        assert b"fake-secret-prod" not in r.content
        assert "fake-secret-prod" not in str(r.url)
        assert "tok-prod" not in r.headers.get("Authorization", "")
    assert rec.to_host(PROD_HOST)  # prod traffic did happen, on its own host


@pytest.mark.asyncio
async def test_tokens_cached_per_realm_on_prod_server():
    rec = Recorder()
    c = make_client(rec)
    await c._make_request("GET", "/a", realm="prod")
    await c._make_request("GET", "/b", realm="prod")
    assert len(rec.tokens_for("prod")) == 1
    assert len(rec.admin_requests) == 2


@pytest.mark.asyncio
async def test_stage_without_server_url_uses_default_server():
    rec = Recorder()
    c = make_client(rec)
    await c._make_request("GET", "/users", realm="stage")
    tok = rec.tokens_for("stage")
    assert len(tok) == 1
    assert str(tok[0].url) == f"{DEFAULT_SERVER}/realms/stage/protocol/openid-connect/token"
    assert form_of(tok[0]) == {
        "grant_type": "client_credentials",
        "client_id": "claude-mcp-stage",
        "client_secret": "fake-secret-stage",
    }
    admin = rec.admin_requests
    assert str(admin[0].url) == f"{DEFAULT_SERVER}/admin/realms/stage/users"
    assert admin[0].headers["Authorization"] == "Bearer tok-stage-1"
    assert rec.to_host(PROD_HOST) == []


@pytest.mark.asyncio
async def test_default_realm_uses_default_server_and_never_touches_prod_host():
    rec = Recorder()
    c = make_client(rec)
    await c._make_request("GET", "/users")
    tok = rec.tokens_for("home")
    assert str(tok[0].url) == f"{DEFAULT_SERVER}/realms/home/protocol/openid-connect/token"
    assert str(rec.admin_requests[0].url) == f"{DEFAULT_SERVER}/admin/realms/home/users"
    assert rec.admin_requests[0].headers["Authorization"] == "Bearer tok-home-1"
    assert rec.to_host(PROD_HOST) == []


@pytest.mark.asyncio
async def test_prod_401_refetches_token_from_prod_server_and_retries_there():
    state = {"prod_admin_calls": 0}

    def status(req):
        if req.url.host == PROD_HOST and "/admin/realms/prod" in req.url.path:
            state["prod_admin_calls"] += 1
            return 401 if state["prod_admin_calls"] == 1 else 200
        return 200

    rec = Recorder(admin_status=status)
    c = make_client(rec)
    await c._make_request("GET", "/users", realm="prod")
    tok = rec.tokens_for("prod")
    assert len(tok) == 2
    assert all(
        str(t.url) == f"{PROD_SERVER}/realms/prod/protocol/openid-connect/token" for t in tok
    )
    admin = rec.admin_requests
    assert len(admin) == 2
    assert all(str(a.url) == f"{PROD_SERVER}/admin/realms/prod/users" for a in admin)
    assert admin[0].headers["Authorization"] == "Bearer tok-prod-1"
    assert admin[1].headers["Authorization"] == "Bearer tok-prod-2"
    assert rec.to_host(DEFAULT_HOST) == []


@pytest.mark.asyncio
async def test_skip_realm_with_credential_realm_prod_uses_prod_server_and_token():
    rec = Recorder(admin_body=lambda req: [{"realm": "prod"}])
    c = make_client(rec)
    result = await c._make_request(
        "GET", "/realms", skip_realm=True, credential_realm="prod"
    )
    assert result == [{"realm": "prod"}]
    tok = rec.tokens_for("prod")
    assert str(tok[0].url) == f"{PROD_SERVER}/realms/prod/protocol/openid-connect/token"
    admin = rec.admin_requests
    assert len(admin) == 1
    assert str(admin[0].url) == f"{PROD_SERVER}/admin/realms"
    assert admin[0].headers["Authorization"] == "Bearer tok-prod-1"
    assert rec.to_host(DEFAULT_HOST) == []


@pytest.mark.asyncio
async def test_skip_realm_without_credential_realm_uses_default_server_and_home_token():
    rec = Recorder(admin_body=lambda req: [{"realm": "home"}])
    c = make_client(rec)
    await c._make_request("GET", "/realms", skip_realm=True)
    admin = rec.admin_requests
    assert len(admin) == 1
    assert str(admin[0].url) == f"{DEFAULT_SERVER}/admin/realms"
    assert admin[0].headers["Authorization"] == "Bearer tok-home-1"
    assert rec.tokens_for("prod") == []
    assert rec.to_host(PROD_HOST) == []


# ---------------------------------------------------------------- get_accessible_realms


def _realms_by_server_and_token(req):
    auth = req.headers["Authorization"]
    if req.url.host == PROD_HOST:
        return [{"realm": "prod"}, {"realm": "stage"}]
    if "tok-stage" in auth:
        return [{"realm": "stage"}]
    return [{"realm": "home"}]


@pytest.mark.asyncio
async def test_accessible_realms_queries_each_server_with_its_own_token(monkeypatch):
    rec = Recorder(admin_body=_realms_by_server_and_token)
    monkeypatch.setattr(realm_tools, "client", make_client(rec))
    await realm_tools.get_accessible_realms()
    assert all(r.url.path == "/admin/realms" for r in rec.admin_requests)
    listing = [(r.url.host, r.headers["Authorization"]) for r in rec.admin_requests]
    assert sorted(listing) == sorted(
        [
            (DEFAULT_HOST, "Bearer tok-home-1"),
            (DEFAULT_HOST, "Bearer tok-stage-1"),
            (PROD_HOST, "Bearer tok-prod-1"),
        ]
    )


@pytest.mark.asyncio
async def test_accessible_realms_returns_union_deduplicated_by_realm(monkeypatch):
    rec = Recorder(admin_body=_realms_by_server_and_token)
    monkeypatch.setattr(realm_tools, "client", make_client(rec))
    result = await realm_tools.get_accessible_realms()
    names = [r["realm"] for r in result]
    assert sorted(names) == ["home", "prod", "stage"]
    assert len(names) == len(set(names))
