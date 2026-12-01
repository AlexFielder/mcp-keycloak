from dotenv import load_dotenv
import json
import os

load_dotenv()


def _read_dpapi_key_file(path: str) -> str:
    """Decrypt a key saved by PowerShell: ConvertTo-SecureString ... | Export-Clixml <path>.

    The <SS> element holds the UTF-16LE secret protected with DPAPI (CurrentUser), so only
    this Windows user on this machine can read it and no plaintext key sits in the MCP config.
    """
    import ctypes
    import ctypes.wintypes as wt
    import xml.etree.ElementTree as ET

    ns = "{http://schemas.microsoft.com/powershell/2004/04}"
    root = ET.parse(os.path.expanduser(os.path.expandvars(path))).getroot()
    ss = root.find(f".//{ns}SS")
    if ss is None or not (ss.text or "").strip():
        raise ValueError(f"{path} holds no SecureString")
    blob = bytes.fromhex(ss.text.strip())

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(blob, len(blob))
    blob_in = DATA_BLOB(len(blob), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    ):
        raise ValueError(f"{path} could not be decrypted as this Windows user")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData).decode("utf-16-le")
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def parse_realm_clients(raw):
    """Parse KEYCLOAK_REALM_CLIENTS: {"<realm>": {"client_id": "...", "secret_file": "..."}}.

    Each extra realm gets its own service-account client, because a token issued by one realm
    (other than master) only works in that realm. The secret stays in a DPAPI file; this value
    holds only the file's path. An optional "server_url" (https only) puts a realm on another
    Keycloak server than SERVER_URL. Error messages name realms only, never the raw text.
    """
    if raw is None or not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise ValueError("KEYCLOAK_REALM_CLIENTS is not valid JSON") from None
    if not isinstance(data, dict):
        raise ValueError(
            "KEYCLOAK_REALM_CLIENTS must be a JSON object keyed by realm name"
        )
    result = {}
    for realm, entry in data.items():
        if not isinstance(entry, dict):
            raise ValueError(
                f"KEYCLOAK_REALM_CLIENTS entry for realm '{realm}' must be an object"
            )
        client_id = entry.get("client_id")
        secret_file = entry.get("secret_file")
        if not isinstance(client_id, str) or not client_id.strip():
            raise ValueError(
                f"KEYCLOAK_REALM_CLIENTS entry for realm '{realm}' needs a client_id"
            )
        if not isinstance(secret_file, str) or not secret_file.strip():
            raise ValueError(
                f"KEYCLOAK_REALM_CLIENTS entry for realm '{realm}' needs a secret_file"
            )
        result[realm] = {"client_id": client_id, "secret_file": secret_file}
        if "server_url" in entry:
            server_url = entry["server_url"]
            # The client secret goes to this address, so plain http is refused.
            if (
                not isinstance(server_url, str)
                or not server_url.strip()
                or not server_url.startswith("https://")
            ):
                raise ValueError(
                    f"KEYCLOAK_REALM_CLIENTS entry for realm '{realm}' needs an https:// server_url"
                )
            result[realm]["server_url"] = server_url.rstrip("/")
    return result


def _client_secret():
    secret = os.getenv("CLIENT_SECRET")
    if secret:
        return secret
    secret_file = os.getenv("CLIENT_SECRET_FILE")
    return _read_dpapi_key_file(secret_file) if secret_file else None


KEYCLOAK_CFG = {
    "server_url": os.getenv("SERVER_URL"),
    "username": os.getenv("USERNAME"),
    "password": os.getenv("PASSWORD"),
    "realm_name": os.getenv("REALM_NAME"),
    "client_id": os.getenv("CLIENT_ID"),
    "client_secret": _client_secret(),
}

REALM_CLIENTS = parse_realm_clients(os.getenv("KEYCLOAK_REALM_CLIENTS"))


def _seq_api_key():
    key = os.getenv("SEQ_API_KEY")
    if key:
        return key
    key_file = os.getenv("SEQ_API_KEY_FILE")
    return _read_dpapi_key_file(key_file) if key_file else None


SEQ_CFG = {
    "url": os.getenv("SEQ_URL", "https://seq.afautomations.co.uk"),
    "api_key": _seq_api_key(),
}
