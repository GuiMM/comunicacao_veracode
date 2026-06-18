"""HTTP client that auto-signs every request with Veracode HMAC auth."""

import os
from typing import Any

import httpx

from .auth import build_auth_header

_DEFAULT_BASE = "https://api.veracode.com"


def _base_url() -> str:
    return os.environ.get("VERACODE_BASE_URL", _DEFAULT_BASE).rstrip("/")


def _headers(url: str, method: str) -> dict[str, str]:
    return {
        "Authorization": build_auth_header(url, method),
        "Content-Type": "application/json",
    }


def get(path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    url = f"{_base_url()}{path}"
    if params:
        query = "&".join(f"{k}={v}" for k, v in params.items() if v is not None)
        signed_url = f"{url}?{query}" if query else url
    else:
        signed_url = url

    with httpx.Client(timeout=60) as client:
        resp = client.get(signed_url, headers=_headers(signed_url, "GET"))
        resp.raise_for_status()
        return resp.json() if resp.content else {}


def post(path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    url = f"{_base_url()}{path}"
    with httpx.Client(timeout=120) as client:
        resp = client.post(url, json=body or {}, headers=_headers(url, "POST"))
        resp.raise_for_status()
        return resp.json() if resp.content else {}


def put(path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    url = f"{_base_url()}{path}"
    with httpx.Client(timeout=60) as client:
        resp = client.put(url, json=body or {}, headers=_headers(url, "PUT"))
        resp.raise_for_status()
        return resp.json() if resp.content else {}


def delete(path: str) -> dict[str, Any]:
    url = f"{_base_url()}{path}"
    with httpx.Client(timeout=30) as client:
        resp = client.delete(url, headers=_headers(url, "DELETE"))
        resp.raise_for_status()
        return resp.json() if resp.content else {}
