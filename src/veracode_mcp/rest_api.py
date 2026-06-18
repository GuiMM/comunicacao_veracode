"""
Veracode REST API wrapper

Exposes the same capabilities as the MCP server via a standard HTTP REST API
using FastAPI. All endpoints sign requests with Veracode HMAC auth automatically.

Start:
    uvicorn veracode_mcp.rest_api:app --host 0.0.0.0 --port 8000

Requires:
    pip install fastapi uvicorn
"""

from __future__ import annotations

import os as _os
import tempfile
from pathlib import Path as _Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Path, UploadFile, File
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from . import client
from . import upload_client
from .auth import get_credentials
from .reports import build_remediation_report

app = FastAPI(
    title="Veracode REST API",
    description="HTTP wrapper for Veracode APIs using HMAC-SHA256 signing.",
    version="0.1.0",
)


def _handle(exc: Exception) -> HTTPException:
    return HTTPException(status_code=502, detail=f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

@app.get("/auth/validate", summary="Validate API credentials")
def validate_credentials() -> Any:
    try:
        get_credentials()
        return client.get("/api/authn/v2/principal")
    except Exception as exc:
        raise _handle(exc)


# ---------------------------------------------------------------------------
# Applications
# ---------------------------------------------------------------------------

@app.get("/applications", summary="List application profiles")
def list_applications(
    name: str | None = Query(None, description="Filter by application name (partial match)."),
    policy_compliance: str | None = Query(
        None,
        description="Filter by compliance status.",
        pattern="^(PASSED|DID_NOT_PASS|CALCULATING|NOT_ASSESSED)$",
    ),
    page: int = Query(0, ge=0, description="Page number (0-based)."),
    size: int = Query(20, ge=1, le=500, description="Page size."),
) -> Any:
    try:
        params: dict[str, Any] = {"page": page, "size": size}
        if name:
            params["name"] = name
        if policy_compliance:
            params["policy_compliance"] = policy_compliance
        return client.get("/appsec/v1/applications", params)
    except Exception as exc:
        raise _handle(exc)


@app.get("/applications/{app_guid}", summary="Get application by GUID")
def get_application(
    app_guid: str = Path(..., description="Application GUID."),
) -> Any:
    try:
        return client.get(f"/appsec/v1/applications/{app_guid}")
    except Exception as exc:
        raise _handle(exc)


class CreateApplicationBody(BaseModel):
    name: str
    business_criticality: str  # VERY_HIGH | HIGH | MEDIUM | LOW | VERY_LOW
    description: str | None = None
    tags: str | None = None


@app.post("/applications", status_code=201, summary="Create application profile")
def create_application(body: CreateApplicationBody) -> Any:
    try:
        payload: dict[str, Any] = {
            "profile": {
                "name": body.name,
                "business_criticality": body.business_criticality,
            }
        }
        if body.description:
            payload["profile"]["description"] = body.description
        if body.tags:
            payload["profile"]["tags"] = body.tags
        return client.post("/appsec/v1/applications", payload)
    except Exception as exc:
        raise _handle(exc)


# ---------------------------------------------------------------------------
# Sandboxes
# ---------------------------------------------------------------------------

@app.get("/applications/{app_guid}/sandboxes", summary="List sandboxes")
def list_sandboxes(
    app_guid: str = Path(..., description="Application GUID."),
) -> Any:
    try:
        return client.get(f"/appsec/v1/applications/{app_guid}/sandboxes")
    except Exception as exc:
        raise _handle(exc)


class CreateSandboxBody(BaseModel):
    name: str


@app.post("/applications/{app_guid}/sandboxes", status_code=201, summary="Create sandbox")
def create_sandbox(
    app_guid: str = Path(..., description="Application GUID."),
    body: CreateSandboxBody = ...,
) -> Any:
    try:
        return client.post(f"/appsec/v1/applications/{app_guid}/sandboxes", {"name": body.name})
    except Exception as exc:
        raise _handle(exc)


# ---------------------------------------------------------------------------
# Static Analysis Scans
# ---------------------------------------------------------------------------

@app.get("/applications/{app_guid}/scans", summary="Get last scan status")
def get_scan_status(
    app_guid: str = Path(..., description="Application GUID."),
    sandbox_guid: str | None = Query(None, description="Optional sandbox GUID."),
) -> Any:
    try:
        if sandbox_guid:
            path = f"/appsec/v1/applications/{app_guid}/sandboxes/{sandbox_guid}/scans"
        else:
            path = f"/appsec/v1/applications/{app_guid}/scans"
        return client.get(path, {"size": 1})
    except Exception as exc:
        raise _handle(exc)


# ---------------------------------------------------------------------------
# Dynamic Analysis
# ---------------------------------------------------------------------------

@app.get("/dynamic-analyses", summary="List Dynamic Analysis configurations")
def list_dynamic_analyses(
    name: str | None = Query(None, description="Filter by analysis name."),
    page: int = Query(0, ge=0),
    size: int = Query(20, ge=1, le=500),
) -> Any:
    try:
        params: dict[str, Any] = {"page": page, "size": size}
        if name:
            params["name"] = name
        return client.get("/was/configservice/v1/analyses", params)
    except Exception as exc:
        raise _handle(exc)


@app.get("/dynamic-analyses/{analysis_id}", summary="Get Dynamic Analysis by ID")
def get_dynamic_analysis(
    analysis_id: str = Path(..., description="Dynamic Analysis ID."),
) -> Any:
    try:
        return client.get(f"/was/configservice/v1/analyses/{analysis_id}")
    except Exception as exc:
        raise _handle(exc)


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

@app.get("/applications/{app_guid}/findings", summary="Get vulnerability findings")
def get_findings(
    app_guid: str = Path(..., description="Application GUID."),
    sandbox_guid: str | None = Query(None, description="Optional sandbox GUID."),
    scan_type: list[str] | None = Query(None, description="Filter by scan type(s): STATIC, DYNAMIC, MANUAL, SCA."),
    severity: list[int] | None = Query(None, description="Filter by severity level(s): 0–5."),
    violates_policy: bool | None = Query(None, description="Return only policy-violating findings."),
    cwe: int | None = Query(None, description="Filter by CWE ID."),
    status: str | None = Query(None, description="Finding status: OPEN or CLOSED."),
    page: int = Query(0, ge=0),
    size: int = Query(20, ge=1, le=500),
) -> Any:
    try:
        params: dict[str, Any] = {"page": page, "size": size}
        if sandbox_guid:
            params["context"] = sandbox_guid
        path = f"/appsec/v2/applications/{app_guid}/findings"
        if scan_type:
            params["scan_type"] = ",".join(scan_type)
        if severity:
            params["severity"] = ",".join(str(s) for s in severity)
        if violates_policy is not None:
            params["violates_policy"] = str(violates_policy).lower()
        if cwe is not None:
            params["cwe"] = cwe
        if status:
            params["status"] = status

        return client.get(path, params)
    except Exception as exc:
        raise _handle(exc)


@app.get("/applications/{app_guid}/findings/{finding_id}", summary="Get finding detail")
def get_finding_detail(
    app_guid: str = Path(..., description="Application GUID."),
    finding_id: int = Path(..., description="Finding issue ID."),
    sandbox_guid: str | None = Query(None, description="Optional sandbox GUID."),
) -> Any:
    try:
        path = f"/appsec/v2/applications/{app_guid}/findings/{finding_id}"
        params: dict[str, Any] = {}
        if sandbox_guid:
            params["context"] = sandbox_guid
        return client.get(path, params or None)
    except Exception as exc:
        raise _handle(exc)


class AnnotateFindingBody(BaseModel):
    # Valid actions: APPDESIGN, OSENV, NETENV, FP, LIBRARY, ACCEPTRISK, APPROVED, REJECTED, COMMENT
    action: str
    comment: str
    sandbox_guid: str | None = None


@app.post(
    "/applications/{app_guid}/annotations",
    status_code=201,
    summary="Annotate findings (comment or mitigation)",
)
def annotate_finding(
    app_guid: str = Path(..., description="Application GUID."),
    finding_id: int = Query(..., description="Finding issue ID to annotate."),
    body: AnnotateFindingBody = ...,
) -> Any:
    try:
        path = f"/appsec/v2/applications/{app_guid}/annotations"
        params: dict[str, Any] = {}
        if body.sandbox_guid:
            params["context"] = body.sandbox_guid
        payload = {
            "issue_list": str(finding_id),
            "action": body.action,
            "comment": body.comment,
        }
        return client.post(
            path + ("?" + "&".join(f"{k}={v}" for k, v in params.items()) if params else ""),
            payload,
        )
    except Exception as exc:
        raise _handle(exc)


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------

@app.get("/policies", summary="List security policies")
def list_policies(
    name: str | None = Query(None, description="Filter by policy name."),
    page: int = Query(0, ge=0),
    size: int = Query(20, ge=1, le=500),
) -> Any:
    try:
        params: dict[str, Any] = {"page": page, "size": size}
        if name:
            params["name"] = name
        return client.get("/appsec/v1/policies", params)
    except Exception as exc:
        raise _handle(exc)


# ---------------------------------------------------------------------------
# Summary Report
# ---------------------------------------------------------------------------

@app.get("/applications/{app_guid}/summary-report", summary="Get summary report")
def get_summary_report(
    app_guid: str = Path(..., description="Application GUID."),
    sandbox_guid: str | None = Query(None, description="Optional sandbox GUID."),
) -> Any:
    try:
        params: dict[str, Any] = {}
        if sandbox_guid:
            params["context"] = sandbox_guid
        return client.get(f"/appsec/v2/applications/{app_guid}/summary_report", params or None)
    except Exception as exc:
        raise _handle(exc)


# ---------------------------------------------------------------------------
# Remediation Report
# ---------------------------------------------------------------------------

class RemediationReportBody(BaseModel):
    sandbox_guid: str | None = None
    scan_type: list[str] | None = None
    min_severity: int = 3
    violates_policy_only: bool = False
    format: str = "markdown"  # "markdown" | "json"


@app.post(
    "/applications/{app_guid}/remediation-report",
    summary="Generate remediation report",
)
def generate_remediation_report(
    app_guid: str = Path(..., description="Application GUID."),
    body: RemediationReportBody = ...,
) -> Any:
    try:
        params: dict[str, Any] = {"size": 500, "page": 0, "status": "OPEN"}
        if body.scan_type:
            params["scan_type"] = ",".join(body.scan_type)
        if body.violates_policy_only:
            params["violates_policy"] = "true"

        path = f"/appsec/v2/applications/{app_guid}/findings"
        if body.sandbox_guid:
            params["context"] = body.sandbox_guid

        all_findings: list[dict[str, Any]] = []
        page = 0
        while True:
            params["page"] = page
            data = client.get(path, params)
            embedded = data.get("_embedded", {})
            findings = embedded.get("findings", [])
            all_findings.extend(findings)
            page_info = data.get("page", {})
            total_pages = page_info.get("total_pages", 1)
            if page + 1 >= total_pages or not findings:
                break
            page += 1

        filtered = [
            f for f in all_findings
            if f.get("finding_details", {}).get("severity", 0) >= body.min_severity
        ]

        report = build_remediation_report(app_guid, filtered, body.format)

        if body.format == "markdown":
            return JSONResponse(content={"report": report})
        return JSONResponse(content={"report": report})

    except Exception as exc:
        raise _handle(exc)


# ---------------------------------------------------------------------------
# XML Upload API endpoints
# NOTE: these use legacy numeric app_id, NOT the GUID used by the REST endpoints
#       above. Obtain app_id from GET /applications/{guid} → field "id".
# ---------------------------------------------------------------------------

@app.post(
    "/upload/applications/{app_id}/file",
    status_code=201,
    summary="Upload artifact for Static Analysis (JAR, WAR, ZIP, etc.)",
    tags=["Upload API"],
)
async def upload_file_endpoint(
    app_id: int = Path(..., description="Legacy numeric application ID (not GUID)."),
    sandbox_id: int | None = Query(None, description="Optional legacy sandbox ID."),
    save_as: str | None = Query(None, description="Optional filename override on the platform."),
    file: UploadFile = File(..., description="Application artifact to upload."),
) -> Any:
    try:
        suffix = _Path(file.filename or "upload").suffix or ".bin"
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
            tmp.write(await file.read())
            tmp_path = tmp.name
        try:
            result = upload_client.upload_file(
                app_id=app_id,
                file_path=tmp_path,
                sandbox_id=sandbox_id,
                save_as=save_as or file.filename,
            )
        finally:
            _os.unlink(tmp_path)
        return result
    except Exception as exc:
        raise _handle(exc)


@app.post(
    "/upload/applications/{app_id}/prescan",
    summary="Start prescan (and optionally auto-start full scan)",
    tags=["Upload API"],
)
def begin_prescan_endpoint(
    app_id: int = Path(..., description="Legacy numeric application ID."),
    auto_scan: bool = Query(True, description="Auto-start full scan after prescan completes."),
    sandbox_id: int | None = Query(None, description="Optional legacy sandbox ID."),
    scan_all_nonfatal_top_level_modules: bool = Query(
        False, description="Include modules with non-fatal prescan errors."
    ),
) -> Any:
    try:
        return upload_client.begin_prescan(
            app_id=app_id,
            auto_scan=auto_scan,
            sandbox_id=sandbox_id,
            scan_all_nonfatal_top_level_modules=scan_all_nonfatal_top_level_modules,
        )
    except Exception as exc:
        raise _handle(exc)


@app.get(
    "/upload/applications/{app_id}/build",
    summary="Get current build/scan status",
    tags=["Upload API"],
)
def get_build_status_endpoint(
    app_id: int = Path(..., description="Legacy numeric application ID."),
    sandbox_id: int | None = Query(None, description="Optional legacy sandbox ID."),
) -> Any:
    try:
        return upload_client.get_build_info(app_id=app_id, sandbox_id=sandbox_id)
    except Exception as exc:
        raise _handle(exc)


@app.get(
    "/upload/applications/{app_id}/prescan-results",
    summary="Get prescan module results",
    tags=["Upload API"],
)
def get_prescan_results_endpoint(
    app_id: int = Path(..., description="Legacy numeric application ID."),
    sandbox_id: int | None = Query(None, description="Optional legacy sandbox ID."),
) -> Any:
    try:
        return upload_client.get_prescan_results(app_id=app_id, sandbox_id=sandbox_id)
    except Exception as exc:
        raise _handle(exc)


@app.post(
    "/upload/applications/{app_id}/scan",
    summary="Start full Static Analysis scan (only when auto_scan=false was used)",
    tags=["Upload API"],
)
def begin_scan_endpoint(
    app_id: int = Path(..., description="Legacy numeric application ID."),
    sandbox_id: int | None = Query(None, description="Optional legacy sandbox ID."),
    scan_all_top_level_modules: bool = Query(True, description="Scan all top-level modules."),
) -> Any:
    try:
        return upload_client.begin_scan(
            app_id=app_id,
            sandbox_id=sandbox_id,
            scan_all_top_level_modules=scan_all_top_level_modules,
        )
    except Exception as exc:
        raise _handle(exc)


@app.get(
    "/upload/applications/{app_id}/files",
    summary="List files uploaded for the current build",
    tags=["Upload API"],
)
def get_uploaded_files_endpoint(
    app_id: int = Path(..., description="Legacy numeric application ID."),
    sandbox_id: int | None = Query(None, description="Optional legacy sandbox ID."),
) -> Any:
    try:
        return upload_client.get_file_list(app_id=app_id, sandbox_id=sandbox_id)
    except Exception as exc:
        raise _handle(exc)
