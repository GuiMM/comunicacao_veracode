"""
Veracode XML Upload API client.

Handles file upload and scan lifecycle via the legacy XML API at
analysiscenter.veracode.com — the only Veracode interface that accepts
binary artifacts (JAR, WAR, ZIP, etc.) for Static Analysis.

Note: this API uses numeric legacy app_id, NOT the GUID used by the REST API.
Obtain the legacy_id from GET /appsec/v1/applications/{guid} (field: id).
"""

from __future__ import annotations

import os
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import httpx

from .auth import build_auth_header

_UPLOAD_BASE = "https://analysiscenter.veracode.com"
_API_PATH = "/api/5.0"

# Threshold above which uploadlargefile.do is used automatically (100 MB)
_LARGE_FILE_THRESHOLD = 100 * 1024 * 1024


def _base() -> str:
    return os.environ.get("VERACODE_UPLOAD_BASE_URL", _UPLOAD_BASE).rstrip("/")


def _signed_url(endpoint: str, params: dict[str, Any] | None) -> str:
    url = f"{_base()}{_API_PATH}/{endpoint}"
    if params:
        qs = "&".join(f"{k}={v}" for k, v in params.items() if v is not None)
        return f"{url}?{qs}" if qs else url
    return url


def _auth(url: str, method: str) -> dict[str, str]:
    return {"Authorization": build_auth_header(url, method)}


# ---------------------------------------------------------------------------
# XML → dict
# ---------------------------------------------------------------------------

def _parse_xml(text: str) -> dict[str, Any]:
    """Recursively convert an XML response to a plain dict, stripping namespaces."""
    def strip_ns(tag: str) -> str:
        return tag.split("}")[-1] if "}" in tag else tag

    def elem_to_dict(elem: ET.Element) -> dict[str, Any]:
        result: dict[str, Any] = dict(elem.attrib)
        for child in elem:
            key = strip_ns(child.tag)
            val = elem_to_dict(child)
            if key in result:
                existing = result[key]
                if not isinstance(existing, list):
                    result[key] = [existing]
                result[key].append(val)
            else:
                result[key] = val
        text = (elem.text or "").strip()
        if text:
            result["_text"] = text
        return result

    root = ET.fromstring(text)
    return {strip_ns(root.tag): elem_to_dict(root)}


# ---------------------------------------------------------------------------
# Low-level HTTP helpers
# ---------------------------------------------------------------------------

def _post_plain(endpoint: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    """POST without a file body (beginprescan, beginscan, etc.)."""
    url = _signed_url(endpoint, params)
    with httpx.Client(timeout=60) as c:
        resp = c.post(url, headers=_auth(url, "POST"))
        resp.raise_for_status()
        return _parse_xml(resp.text) if resp.content else {}


def _get_xml(endpoint: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    """GET for info endpoints (getbuildinfo, getprescanresults, etc.)."""
    url = _signed_url(endpoint, params)
    with httpx.Client(timeout=60) as c:
        resp = c.get(url, headers=_auth(url, "GET"))
        resp.raise_for_status()
        return _parse_xml(resp.text) if resp.content else {}


def _post_multipart(
    endpoint: str,
    params: dict[str, Any],
    file_path: str,
    form_field: str = "file",
) -> dict[str, Any]:
    """POST multipart/form-data — used by uploadfile.do."""
    url = _signed_url(endpoint, params)
    p = Path(file_path)
    with httpx.Client(timeout=600) as c, p.open("rb") as fh:
        resp = c.post(
            url,
            headers=_auth(url, "POST"),
            files={form_field: (p.name, fh, "application/octet-stream")},
        )
        resp.raise_for_status()
        return _parse_xml(resp.text) if resp.content else {}


def _post_binary(
    endpoint: str,
    params: dict[str, Any],
    file_path: str,
) -> dict[str, Any]:
    """POST raw binary stream — used by uploadlargefile.do."""
    url = _signed_url(endpoint, params)
    p = Path(file_path)
    size = p.stat().st_size
    headers = {
        **_auth(url, "POST"),
        "Content-Type": "binary/octet-stream",
        "Content-Length": str(size),
    }
    with httpx.Client(timeout=600) as c, p.open("rb") as fh:
        resp = c.post(url, headers=headers, content=fh)
        resp.raise_for_status()
        return _parse_xml(resp.text) if resp.content else {}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def upload_file(
    app_id: int,
    file_path: str,
    sandbox_id: int | None = None,
    save_as: str | None = None,
) -> dict[str, Any]:
    """
    Upload an application artifact for scanning.

    Automatically uses uploadlargefile.do for files >= 100 MB to avoid timeouts.
    Returns the filelist XML response as a dict.
    """
    p = Path(file_path)
    if not p.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    params: dict[str, Any] = {"app_id": app_id}
    if sandbox_id is not None:
        params["sandbox_id"] = sandbox_id
    if save_as:
        params["save_as"] = save_as

    if p.stat().st_size >= _LARGE_FILE_THRESHOLD:
        params["filename"] = save_as or p.name
        return _post_binary("uploadlargefile.do", params, file_path)

    return _post_multipart("uploadfile.do", params, file_path)


def begin_prescan(
    app_id: int,
    auto_scan: bool = True,
    sandbox_id: int | None = None,
    scan_all_nonfatal_top_level_modules: bool = False,
    include_new_modules: bool = True,
) -> dict[str, Any]:
    """
    Start the prescan phase.

    With auto_scan=True the full scan begins automatically after prescan completes,
    which is recommended for most automated workflows.
    """
    params: dict[str, Any] = {
        "app_id": app_id,
        "auto_scan": str(auto_scan).lower(),
        "scan_all_nonfatal_top_level_modules": str(scan_all_nonfatal_top_level_modules).lower(),
        "include_new_modules": str(include_new_modules).lower(),
    }
    if sandbox_id is not None:
        params["sandbox_id"] = sandbox_id
    return _post_plain("beginprescan.do", params)


def get_build_info(
    app_id: int,
    sandbox_id: int | None = None,
) -> dict[str, Any]:
    """
    Get current build/scan status.

    Poll this endpoint (every 2+ minutes) to check if a scan has finished.
    Key field: build.analysis_unit[].status
    Terminal statuses: 'Results Ready', 'No Modules Defined', 'Incomplete'
    """
    params: dict[str, Any] = {"app_id": app_id}
    if sandbox_id is not None:
        params["sandbox_id"] = sandbox_id
    return _get_xml("getbuildinfo.do", params)


def get_prescan_results(
    app_id: int,
    sandbox_id: int | None = None,
) -> dict[str, Any]:
    """
    Get prescan module results.

    Use this to retrieve module IDs before calling begin_scan manually.
    Each module entry has an 'id' field to pass to begin_scan.
    """
    params: dict[str, Any] = {"app_id": app_id}
    if sandbox_id is not None:
        params["sandbox_id"] = sandbox_id
    return _get_xml("getprescanresults.do", params)


def begin_scan(
    app_id: int,
    sandbox_id: int | None = None,
    scan_all_top_level_modules: bool = True,
) -> dict[str, Any]:
    """
    Start the full Static Analysis scan.

    Only needed when begin_prescan was called with auto_scan=False.
    Using scan_all_top_level_modules=True is recommended to avoid
    missing modules due to non-fatal prescan errors.
    """
    params: dict[str, Any] = {
        "app_id": app_id,
        "scan_all_top_level_modules": str(scan_all_top_level_modules).lower(),
    }
    if sandbox_id is not None:
        params["sandbox_id"] = sandbox_id
    return _post_plain("beginscan.do", params)


def get_file_list(
    app_id: int,
    sandbox_id: int | None = None,
) -> dict[str, Any]:
    """List files currently uploaded for an application build."""
    params: dict[str, Any] = {"app_id": app_id}
    if sandbox_id is not None:
        params["sandbox_id"] = sandbox_id
    return _get_xml("getfilelist.do", params)
