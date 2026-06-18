"""
Veracode HMAC-SHA256 request signing.

Implements the Veracode authorization header per:
https://docs.veracode.com/r/c_hmac_signing_example
"""

import hashlib
import hmac
import os
import secrets
import time
from urllib.parse import urlparse


_VERACODE_PREFIX = "VERACODE-HMAC-SHA-256"
_REQUEST_VERSION = "vcode_request_data_1"


def _hmac_sha256(key: bytes, data: str) -> bytes:
    return hmac.new(key, data.encode("utf-8"), hashlib.sha256).digest()


def get_credentials() -> tuple[str, str]:
    """Read API ID and secret from environment variables."""
    api_id = os.environ.get("VERACODE_API_ID", "")
    api_secret = os.environ.get("VERACODE_API_SECRET", "")
    if not api_id or not api_secret:
        raise ValueError(
            "VERACODE_API_ID and VERACODE_API_SECRET environment variables must be set"
        )
    return api_id, api_secret


def build_auth_header(url: str, method: str) -> str:
    """
    Build the VERACODE-HMAC-SHA-256 Authorization header for a request.

    The signing chain:
      key_nonce = HMAC(secret_bytes, nonce)
      key_date  = HMAC(key_nonce, timestamp_ms)
      key_sig   = HMAC(key_date, REQUEST_VERSION)
      signature = HMAC(key_sig, signing_data).hex()
    """
    api_id, api_secret = get_credentials()

    parsed = urlparse(url)
    host = parsed.netloc
    url_path = parsed.path
    if parsed.query:
        url_path = f"{url_path}?{parsed.query}"

    timestamp_ms = str(int(time.time() * 1000))
    nonce = secrets.token_hex(16)  # 32 hex chars

    signing_data = (
        f"id={api_id}\n"
        f"host={host}\n"
        f"url={url_path}\n"
        f"method={method.upper()}\n"
        f"ts={timestamp_ms}\n"
        f"nonce={nonce}\n"
        f"{_REQUEST_VERSION}"
    )

    secret_bytes = bytes.fromhex(api_secret)
    key_nonce = _hmac_sha256(secret_bytes, nonce)
    key_date = _hmac_sha256(key_nonce, timestamp_ms)
    key_sig = _hmac_sha256(key_date, _REQUEST_VERSION)
    signature = _hmac_sha256(key_sig, signing_data).hex()

    return (
        f"{_VERACODE_PREFIX} "
        f"id={api_id},"
        f"ts={timestamp_ms},"
        f"nonce={nonce},"
        f"sig={signature}"
    )
