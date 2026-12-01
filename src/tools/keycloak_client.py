import httpx
import time
import datetime
import json
import logging
from typing import Any, Callable, Dict, List, Optional, Tuple
from ..common.config import KEYCLOAK_CFG, REALM_CLIENTS, SEQ_CFG, _read_dpapi_key_file
from ..common.const import DEFAULT_REALM, DEFAULT_REQUEST_TIMEOUT

logger = logging.getLogger(__name__)


class SeqLogger:
    """Minimal CLEF logger that POSTs structured events to Seq."""

    def __init__(
        self, seq_url: str, api_key: Optional[str], app_name: str = "keycloak-mcp"
    ):
        self.ingest_url = f"{seq_url.rstrip('/')}/api/events/raw?clef"
        self.api_key = api_key
        self.app_name = app_name
        self._client: Optional[httpx.AsyncClient] = None

    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=5)
        return self._client

    async def emit(self, level: str, message_template: str, **props):
        """Send a single CLEF event to Seq."""
        if not self.api_key:
            return
        event = {
            "@t": datetime.datetime.utcnow().isoformat() + "Z",
            "@l": level,
            "@mt": message_template,
            "Application": self.app_name,
            **props,
        }
        try:
            client = await self._ensure_client()
            headers = {
                "X-Seq-ApiKey": self.api_key,
                "Content-Type": "application/vnd.serilog.clef",
            }
            response = await client.post(
                self.ingest_url, content=json.dumps(event), headers=headers
            )
            if response.status_code >= 400:
                logger.warning(
                    f"SeqLogger: Seq returned {response.status_code} for event: {message_template}"
                )
        except Exception as e:
            logger.warning(f"SeqLogger: Failed to send event to Seq: {e}")

    async def close(self):
        if self._client:
            await self._client.aclose()
            self._client = None


class KeycloakClient:
    """Keycloak admin REST client holding one client-credentials token per realm.

    A token issued by a realm other than master only works in that realm, so each extra realm
    (KEYCLOAK_REALM_CLIENTS) has its own service-account client and secret file. Requests for the
    default realm, and realm-less requests (skip_realm), use the default credential.
    """

    def __init__(
        self,
        *,
        server_url: Optional[str] = None,
        realm_name: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        realm_clients: Optional[Dict[str, Dict[str, str]]] = None,
        secret_loader: Optional[Callable[[str], str]] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self.server_url = server_url or KEYCLOAK_CFG["server_url"]
        self.username = KEYCLOAK_CFG["username"]
        self.password = KEYCLOAK_CFG["password"]
        self.realm_name = realm_name or KEYCLOAK_CFG["realm_name"] or DEFAULT_REALM
        self.client_id = client_id or KEYCLOAK_CFG["client_id"]
        self.client_secret = (
            client_secret
            if client_secret is not None
            else KEYCLOAK_CFG["client_secret"]
        )
        self.realm_clients = dict(
            realm_clients if realm_clients is not None else REALM_CLIENTS
        )
        self._secret_loader = secret_loader or _read_dpapi_key_file
        self._extra_secrets: Dict[str, str] = {}
        self._tokens: Dict[str, str] = {}
        self._transport = transport
        self._client = None
        self._seq = SeqLogger(SEQ_CFG["url"], SEQ_CFG["api_key"])

    @property
    def token(self) -> Optional[str]:
        """The default realm's token (kept for callers of the old single-token API)."""
        return self._tokens.get(self.realm_name)

    def configured_realms(self) -> List[str]:
        """The default realm first, then each extra realm with its own credential."""
        return [self.realm_name] + [
            r for r in self.realm_clients if r != self.realm_name
        ]

    def _credential_realm(self, target_realm: Optional[str]) -> str:
        """The realm whose token may call the admin API for target_realm (None = realm-less)."""
        if target_realm is None or target_realm == self.realm_name:
            return self.realm_name
        if target_realm in self.realm_clients:
            return target_realm
        if self.realm_name == "master":
            # Master-realm admins can be granted roles in other realms.
            return self.realm_name
        raise ValueError(
            f"Realm '{target_realm}' has no credential: add it to KEYCLOAK_REALM_CLIENTS "
            f"(configured realms: {', '.join(self.configured_realms())})"
        )

    def _credentials(self, cred_realm: str) -> Tuple[str, str]:
        if cred_realm != self.realm_name and cred_realm in self.realm_clients:
            entry = self.realm_clients[cred_realm]
            if cred_realm not in self._extra_secrets:
                # Read lazily, so an unused realm's missing file doesn't stop the server.
                self._extra_secrets[cred_realm] = self._secret_loader(
                    entry["secret_file"]
                )
            return entry["client_id"], self._extra_secrets[cred_realm]
        return self.client_id, self.client_secret

    def _server_for(self, cred_realm: str) -> str:
        """The Keycloak server holding cred_realm: its own server_url, else SERVER_URL.

        A credential is only ever sent to its own realm's server.
        """
        if cred_realm != self.realm_name and cred_realm in self.realm_clients:
            return self.realm_clients[cred_realm].get("server_url") or self.server_url
        return self.server_url

    async def _ensure_client(self):
        """Ensure httpx async client exists"""
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=DEFAULT_REQUEST_TIMEOUT, transport=self._transport
            )
        return self._client

    async def _get_token(self, cred_realm: Optional[str] = None) -> str:
        """Get an access token for cred_realm using the client credentials flow"""
        cred_realm = cred_realm or self.realm_name
        client_id, client_secret = self._credentials(cred_realm)
        token_url = (
            f"{self._server_for(cred_realm)}/realms/{cred_realm}"
            "/protocol/openid-connect/token"
        )

        data = {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        }

        client = await self._ensure_client()
        t0 = time.monotonic()
        try:
            response = await client.post(token_url, data=data)
            response.raise_for_status()
            elapsed = int((time.monotonic() - t0) * 1000)
            token = response.json()["access_token"]
            self._tokens[cred_realm] = token
            await self._seq.emit(
                "Information",
                "Keycloak token acquired for {ClientId} in {ElapsedMs}ms",
                ClientId=client_id,
                ElapsedMs=elapsed,
                Realm=cred_realm,
            )
            return token
        except Exception as e:
            elapsed = int((time.monotonic() - t0) * 1000)
            await self._seq.emit(
                "Error",
                "Keycloak token acquisition failed for {ClientId}: {Error}",
                ClientId=client_id,
                ElapsedMs=elapsed,
                Realm=cred_realm,
                Error=str(e),
            )
            raise

    async def _get_headers(self, cred_realm: Optional[str] = None) -> Dict[str, str]:
        """Get headers with the authorization token for cred_realm"""
        cred_realm = cred_realm or self.realm_name
        token = self._tokens.get(cred_realm) or await self._get_token(cred_realm)
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

    async def _make_request(
        self,
        method: str,
        endpoint: str,
        data: Optional[Dict] = None,
        params: Optional[Dict] = None,
        skip_realm: bool = False,
        realm: Optional[str] = None,
        credential_realm: Optional[str] = None,
    ) -> Any:
        """Make authenticated request to Keycloak API.

        credential_realm (skip_realm requests only) picks which configured realm's token to send.
        """
        target_realm = None
        if skip_realm:
            cred_realm = credential_realm or self.realm_name
            url = f"{self._server_for(cred_realm)}/admin{endpoint}"
        else:
            # Use provided realm or fall back to configured realm
            target_realm = realm if realm is not None else self.realm_name
            cred_realm = self._credential_realm(target_realm)
            url = (
                f"{self._server_for(cred_realm)}/admin/realms/{target_realm}{endpoint}"
            )

        t0 = time.monotonic()
        try:
            client = await self._ensure_client()
            headers = await self._get_headers(cred_realm)

            response = await client.request(
                method=method,
                url=url,
                headers=headers,
                json=data,
                params=params,
            )

            # If token expired, refresh and retry
            if response.status_code == 401:
                await self._get_token(cred_realm)
                headers = await self._get_headers(cred_realm)
                response = await client.request(
                    method=method,
                    url=url,
                    headers=headers,
                    json=data,
                    params=params,
                )

            response.raise_for_status()
            elapsed = int((time.monotonic() - t0) * 1000)
            await self._seq.emit(
                "Information",
                "{Method} {Endpoint} responded {StatusCode} in {ElapsedMs}ms",
                Method=method,
                Endpoint=endpoint,
                StatusCode=response.status_code,
                ElapsedMs=elapsed,
                Realm=target_realm if not skip_realm else None,
            )

            if response.content:
                return response.json()
            return None

        except httpx.RequestError as e:
            elapsed = int((time.monotonic() - t0) * 1000)
            await self._seq.emit(
                "Error",
                "{Method} {Endpoint} request failed: {Error}",
                Method=method,
                Endpoint=endpoint,
                ElapsedMs=elapsed,
                Error=str(e),
            )
            raise Exception(f"Keycloak API request failed: {str(e)}")
        except httpx.HTTPStatusError as e:
            elapsed = int((time.monotonic() - t0) * 1000)
            await self._seq.emit(
                "Error",
                "{Method} {Endpoint} returned {StatusCode}: {Error}",
                Method=method,
                Endpoint=endpoint,
                StatusCode=e.response.status_code,
                ElapsedMs=elapsed,
                Error=str(e),
            )
            raise

    async def close(self):
        """Close the httpx client"""
        if self._client:
            await self._client.aclose()
            self._client = None
        await self._seq.close()
