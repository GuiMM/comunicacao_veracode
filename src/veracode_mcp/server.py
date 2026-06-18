"""
Veracode MCP Server

Exposes Veracode REST API capabilities as MCP tools:
  - Authentication validation
  - Application management
  - Static / Dynamic / Pipeline scan submission and status
  - Findings (vulnerability) query
  - Remediation report generation
"""

import json
import os
from typing import Any

import mcp.types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server

from . import client
from . import upload_client
from .auth import get_credentials
from .reports import build_remediation_report

app = Server("veracode-mcp")


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def _ok(data: Any) -> list[types.TextContent]:
    text = json.dumps(data, indent=2) if not isinstance(data, str) else data
    return [types.TextContent(type="text", text=text)]


def _err(msg: str) -> list[types.TextContent]:
    return [types.TextContent(type="text", text=f"ERROR: {msg}")]


# ---------------------------------------------------------------------------
# Tool list
# ---------------------------------------------------------------------------

@app.list_tools()
async def list_tools() -> list[types.Tool]:
    return [
        # ── Auth ─────────────────────────────────────────────────────────────
        types.Tool(
            name="validate_credentials",
            description=(
                "Validate Veracode API credentials by calling the /api/authn/v2/principal "
                "endpoint. Returns the authenticated user's details."
            ),
            inputSchema={"type": "object", "properties": {}, "required": []},
        ),
        # ── Applications ─────────────────────────────────────────────────────
        types.Tool(
            name="list_applications",
            description="List all application profiles in the Veracode portfolio.",
            inputSchema={
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Filter by application name (partial match).",
                    },
                    "policy_compliance": {
                        "type": "string",
                        "description": "Filter by compliance status: PASSED, DID_NOT_PASS, CALCULATING, NOT_ASSESSED.",
                        "enum": ["PASSED", "DID_NOT_PASS", "CALCULATING", "NOT_ASSESSED"],
                    },
                    "page": {"type": "integer", "description": "Page number (0-based)."},
                    "size": {"type": "integer", "description": "Page size (default 20, max 500)."},
                },
                "required": [],
            },
        ),
        types.Tool(
            name="get_application",
            description="Get details for a specific application by its GUID.",
            inputSchema={
                "type": "object",
                "properties": {
                    "app_guid": {
                        "type": "string",
                        "description": "Application GUID (e.g. 12345678-abcd-1234-abcd-123456789012).",
                    }
                },
                "required": ["app_guid"],
            },
        ),
        types.Tool(
            name="create_application",
            description="Create a new Veracode application profile.",
            inputSchema={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Application name."},
                    "business_criticality": {
                        "type": "string",
                        "description": "Business criticality level.",
                        "enum": ["VERY_HIGH", "HIGH", "MEDIUM", "LOW", "VERY_LOW"],
                    },
                    "description": {"type": "string", "description": "Optional description."},
                    "tags": {
                        "type": "string",
                        "description": "Comma-separated list of tags.",
                    },
                },
                "required": ["name", "business_criticality"],
            },
        ),
        # ── Sandboxes ────────────────────────────────────────────────────────
        types.Tool(
            name="list_sandboxes",
            description="List sandboxes (development environments) for an application.",
            inputSchema={
                "type": "object",
                "properties": {
                    "app_guid": {"type": "string", "description": "Application GUID."}
                },
                "required": ["app_guid"],
            },
        ),
        types.Tool(
            name="create_sandbox",
            description="Create a development sandbox for an application.",
            inputSchema={
                "type": "object",
                "properties": {
                    "app_guid": {"type": "string", "description": "Application GUID."},
                    "name": {"type": "string", "description": "Sandbox name."},
                },
                "required": ["app_guid", "name"],
            },
        ),
        # ── Static Analysis Scans ────────────────────────────────────────────
        types.Tool(
            name="get_scan_status",
            description=(
                "Get the last policy scan status for an application, including build status, "
                "submission date, and whether results are available."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "app_guid": {"type": "string", "description": "Application GUID."},
                    "sandbox_guid": {
                        "type": "string",
                        "description": "Optional sandbox GUID to query a development scan.",
                    },
                },
                "required": ["app_guid"],
            },
        ),
        # ── Dynamic Analysis ─────────────────────────────────────────────────
        types.Tool(
            name="list_dynamic_analyses",
            description="List all Dynamic Analysis (DAST) configurations.",
            inputSchema={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Filter by analysis name."},
                    "page": {"type": "integer"},
                    "size": {"type": "integer"},
                },
                "required": [],
            },
        ),
        types.Tool(
            name="get_dynamic_analysis",
            description="Get details of a specific Dynamic Analysis by its ID.",
            inputSchema={
                "type": "object",
                "properties": {
                    "analysis_id": {"type": "string", "description": "Dynamic Analysis ID."}
                },
                "required": ["analysis_id"],
            },
        ),
        # ── Findings ─────────────────────────────────────────────────────────
        types.Tool(
            name="get_findings",
            description=(
                "Retrieve vulnerability findings for an application. "
                "Supports filtering by severity, CWE, scan type, and status."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "app_guid": {"type": "string", "description": "Application GUID."},
                    "sandbox_guid": {
                        "type": "string",
                        "description": "Optional sandbox GUID for development scan findings.",
                    },
                    "scan_type": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["STATIC", "DYNAMIC", "MANUAL", "SCA"],
                        },
                        "description": "Filter by scan type(s).",
                    },
                    "severity": {
                        "type": "array",
                        "items": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 5,
                        },
                        "description": "Filter by severity level(s): 0=Info, 1=Very Low, 2=Low, 3=Medium, 4=High, 5=Very High.",
                    },
                    "violates_policy": {
                        "type": "boolean",
                        "description": "If true, return only findings that violate policy.",
                    },
                    "cwe": {
                        "type": "integer",
                        "description": "Filter by CWE ID.",
                    },
                    "status": {
                        "type": "string",
                        "description": "Finding status filter.",
                        "enum": ["OPEN", "CLOSED"],
                    },
                    "page": {"type": "integer", "description": "Page number (0-based)."},
                    "size": {"type": "integer", "description": "Page size (default 20, max 500)."},
                },
                "required": ["app_guid"],
            },
        ),
        types.Tool(
            name="get_finding_detail",
            description="Get full details for a single finding including stack traces and annotations.",
            inputSchema={
                "type": "object",
                "properties": {
                    "app_guid": {"type": "string", "description": "Application GUID."},
                    "finding_id": {"type": "integer", "description": "Finding issue ID."},
                    "sandbox_guid": {"type": "string"},
                },
                "required": ["app_guid", "finding_id"],
            },
        ),
        types.Tool(
            name="annotate_finding",
            description=(
                "Add a mitigation or comment to a finding. "
                "Actions: APPDESIGN, OSENV, NETENV, FP, LIBRARY, ACCEPTRISK, APPROVED, REJECTED, COMMENT."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "app_guid": {"type": "string"},
                    "finding_id": {"type": "integer"},
                    "action": {
                        "type": "string",
                        "enum": ["APPDESIGN", "OSENV", "NETENV", "FP", "LIBRARY", "ACCEPTRISK", "APPROVED", "REJECTED", "COMMENT"],
                    },
                    "comment": {"type": "string", "description": "Annotation text."},
                    "sandbox_guid": {"type": "string"},
                },
                "required": ["app_guid", "finding_id", "action", "comment"],
            },
        ),
        # ── Policy ───────────────────────────────────────────────────────────
        types.Tool(
            name="list_policies",
            description="List all security policies defined in the organization.",
            inputSchema={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Filter by policy name."},
                    "page": {"type": "integer"},
                    "size": {"type": "integer"},
                },
                "required": [],
            },
        ),
        # ── Summary Report ───────────────────────────────────────────────────
        types.Tool(
            name="get_summary_report",
            description="Get a high-level summary report for the most recent scan of an application.",
            inputSchema={
                "type": "object",
                "properties": {
                    "app_guid": {
                        "type": "string",
                        "description": "Application GUID. Use list_applications to obtain it.",
                    },
                    "sandbox_guid": {
                        "type": "string",
                        "description": "Optional sandbox GUID to retrieve a sandbox summary report.",
                    },
                },
                "required": ["app_guid"],
            },
        ),
        # ── Remediation Report ───────────────────────────────────────────────
        types.Tool(
            name="generate_remediation_report",
            description=(
                "Generate a structured remediation report for an application. "
                "The report groups findings by severity and category, includes CWE descriptions, "
                "and provides actionable fix recommendations for each vulnerability type."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "app_guid": {"type": "string", "description": "Application GUID."},
                    "sandbox_guid": {"type": "string", "description": "Optional sandbox GUID."},
                    "scan_type": {
                        "type": "array",
                        "items": {"type": "string", "enum": ["STATIC", "DYNAMIC", "MANUAL", "SCA"]},
                        "description": "Limit to specific scan types. Defaults to all.",
                    },
                    "min_severity": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 5,
                        "description": "Minimum severity to include (default 3 = Medium+).",
                    },
                    "violates_policy_only": {
                        "type": "boolean",
                        "description": "Include only policy-violating findings (default false).",
                    },
                    "format": {
                        "type": "string",
                        "enum": ["markdown", "json"],
                        "description": "Output format (default markdown).",
                    },
                },
                "required": ["app_guid"],
            },
        ),
        # ── XML Upload API ────────────────────────────────────────────────
        types.Tool(
            name="upload_file",
            description=(
                "Upload a local application artifact (JAR, WAR, EAR, ZIP, APK, etc.) "
                "to Veracode for Static Analysis. "
                "Uses the legacy numeric app_id (not GUID) — obtain it from get_application. "
                "Files >= 100 MB are streamed automatically to avoid timeouts."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "app_id": {
                        "type": "integer",
                        "description": "Legacy numeric application ID (field 'id' in get_application response).",
                    },
                    "file_path": {
                        "type": "string",
                        "description": "Absolute path to the file on the local filesystem.",
                    },
                    "sandbox_id": {
                        "type": "integer",
                        "description": "Optional legacy sandbox ID to upload into a development sandbox.",
                    },
                    "save_as": {
                        "type": "string",
                        "description": "Optional alternative filename to use on the Veracode platform.",
                    },
                },
                "required": ["app_id", "file_path"],
            },
        ),
        types.Tool(
            name="begin_prescan",
            description=(
                "Start the prescan phase for an application build. "
                "With auto_scan=true (default) the full scan starts automatically after prescan. "
                "Call get_build_status to monitor progress."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "app_id": {"type": "integer", "description": "Legacy numeric application ID."},
                    "auto_scan": {
                        "type": "boolean",
                        "description": "Automatically start full scan after prescan completes (default true).",
                    },
                    "sandbox_id": {"type": "integer", "description": "Optional legacy sandbox ID."},
                    "scan_all_nonfatal_top_level_modules": {
                        "type": "boolean",
                        "description": "Include modules with non-fatal prescan errors (default false).",
                    },
                },
                "required": ["app_id"],
            },
        ),
        types.Tool(
            name="get_build_status",
            description=(
                "Check the current build/scan status for an application. "
                "Poll this every 2+ minutes after begin_prescan to know when results are ready. "
                "When analysis_unit.status is 'Results Ready' the scan is complete."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "app_id": {"type": "integer", "description": "Legacy numeric application ID."},
                    "sandbox_id": {"type": "integer", "description": "Optional legacy sandbox ID."},
                },
                "required": ["app_id"],
            },
        ),
        types.Tool(
            name="get_prescan_results",
            description=(
                "Retrieve prescan module details after prescan completes. "
                "Use this to inspect which modules were detected and get module IDs "
                "before calling begin_scan manually (when auto_scan=false)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "app_id": {"type": "integer", "description": "Legacy numeric application ID."},
                    "sandbox_id": {"type": "integer", "description": "Optional legacy sandbox ID."},
                },
                "required": ["app_id"],
            },
        ),
        types.Tool(
            name="begin_scan",
            description=(
                "Manually start the full Static Analysis scan. "
                "Only needed when begin_prescan was called with auto_scan=false. "
                "If auto_scan=true was used, the scan starts automatically — do not call this."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "app_id": {"type": "integer", "description": "Legacy numeric application ID."},
                    "sandbox_id": {"type": "integer", "description": "Optional legacy sandbox ID."},
                    "scan_all_top_level_modules": {
                        "type": "boolean",
                        "description": "Scan all top-level modules (default true, recommended).",
                    },
                },
                "required": ["app_id"],
            },
        ),
        types.Tool(
            name="get_uploaded_files",
            description="List files currently uploaded for an application build.",
            inputSchema={
                "type": "object",
                "properties": {
                    "app_id": {"type": "integer", "description": "Legacy numeric application ID."},
                    "sandbox_id": {"type": "integer", "description": "Optional legacy sandbox ID."},
                },
                "required": ["app_id"],
            },
        ),
    ]


# ---------------------------------------------------------------------------
# Tool dispatch
# ---------------------------------------------------------------------------

@app.call_tool()
async def call_tool(name: str, arguments: dict[str, Any]) -> list[types.TextContent]:
    try:
        match name:
            # ── Auth ─────────────────────────────────────────────────────
            case "validate_credentials":
                result = client.get("/api/authn/v2/principal")
                return _ok(result)

            # ── Applications ─────────────────────────────────────────────
            case "list_applications":
                params = {
                    k: arguments[k]
                    for k in ("name", "policy_compliance", "page", "size")
                    if k in arguments
                }
                result = client.get("/appsec/v1/applications", params)
                return _ok(result)

            case "get_application":
                guid = arguments["app_guid"]
                result = client.get(f"/appsec/v1/applications/{guid}")
                return _ok(result)

            case "create_application":
                body: dict[str, Any] = {
                    "profile": {
                        "name": arguments["name"],
                        "business_criticality": arguments["business_criticality"],
                    }
                }
                if "description" in arguments:
                    body["profile"]["description"] = arguments["description"]
                if "tags" in arguments:
                    body["profile"]["tags"] = arguments["tags"]
                result = client.post("/appsec/v1/applications", body)
                return _ok(result)

            # ── Sandboxes ─────────────────────────────────────────────────
            case "list_sandboxes":
                guid = arguments["app_guid"]
                result = client.get(f"/appsec/v1/applications/{guid}/sandboxes")
                return _ok(result)

            case "create_sandbox":
                guid = arguments["app_guid"]
                body = {"name": arguments["name"]}
                result = client.post(f"/appsec/v1/applications/{guid}/sandboxes", body)
                return _ok(result)

            # ── Scans ─────────────────────────────────────────────────────
            case "get_scan_status":
                guid = arguments["app_guid"]
                sandbox = arguments.get("sandbox_guid")
                if sandbox:
                    path = f"/appsec/v1/applications/{guid}/sandboxes/{sandbox}/scans"
                else:
                    path = f"/appsec/v1/applications/{guid}/scans"
                result = client.get(path, {"size": 1})
                return _ok(result)

            # ── Dynamic Analysis ──────────────────────────────────────────
            case "list_dynamic_analyses":
                params = {
                    k: arguments[k]
                    for k in ("name", "page", "size")
                    if k in arguments
                }
                result = client.get("/was/configservice/v1/analyses", params)
                return _ok(result)

            case "get_dynamic_analysis":
                aid = arguments["analysis_id"]
                result = client.get(f"/was/configservice/v1/analyses/{aid}")
                return _ok(result)

            # ── Findings ──────────────────────────────────────────────────
            case "get_findings":
                guid = arguments["app_guid"]
                sandbox = arguments.get("sandbox_guid")
                path = f"/appsec/v2/applications/{guid}/findings"

                params: dict[str, Any] = {}
                if sandbox:
                    params["context"] = sandbox
                if "scan_type" in arguments:
                    params["scan_type"] = ",".join(arguments["scan_type"])
                if "severity" in arguments:
                    params["severity"] = ",".join(str(s) for s in arguments["severity"])
                if "violates_policy" in arguments:
                    params["violates_policy"] = str(arguments["violates_policy"]).lower()
                if "cwe" in arguments:
                    params["cwe"] = arguments["cwe"]
                if "status" in arguments:
                    params["status"] = arguments["status"]
                if "page" in arguments:
                    params["page"] = arguments["page"]
                if "size" in arguments:
                    params["size"] = arguments["size"]

                result = client.get(path, params or None)
                return _ok(result)

            case "get_finding_detail":
                guid = arguments["app_guid"]
                fid = arguments["finding_id"]
                sandbox = arguments.get("sandbox_guid")
                path = f"/appsec/v2/applications/{guid}/findings/{fid}"
                result = client.get(path, {"context": sandbox} if sandbox else None)
                return _ok(result)

            case "annotate_finding":
                guid = arguments["app_guid"]
                fid = arguments["finding_id"]
                sandbox = arguments.get("sandbox_guid")
                path = f"/appsec/v2/applications/{guid}/annotations"
                if sandbox:
                    path = f"{path}?context={sandbox}"
                body = {
                    "issue_list": str(fid),
                    "action": arguments["action"],
                    "comment": arguments["comment"],
                }
                result = client.post(path, body)
                return _ok(result)

            # ── Policy ────────────────────────────────────────────────────
            case "list_policies":
                params = {
                    k: arguments[k]
                    for k in ("name", "page", "size")
                    if k in arguments
                }
                result = client.get("/appsec/v1/policies", params or None)
                return _ok(result)

            # ── Summary Report ────────────────────────────────────────────
            case "get_summary_report":
                guid = arguments["app_guid"]
                sandbox = arguments.get("sandbox_guid")
                result = client.get(
                    f"/appsec/v2/applications/{guid}/summary_report",
                    {"context": sandbox} if sandbox else None,
                )
                return _ok(result)

            # ── Remediation Report ────────────────────────────────────────
            case "generate_remediation_report":
                guid = arguments["app_guid"]
                sandbox = arguments.get("sandbox_guid")
                scan_types = arguments.get("scan_type")
                min_sev = arguments.get("min_severity", 3)
                policy_only = arguments.get("violates_policy_only", False)
                fmt = arguments.get("format", "markdown")

                # Collect all findings (paginate up to 500 per page)
                params: dict[str, Any] = {"size": 500, "page": 0, "status": "OPEN"}
                if scan_types:
                    params["scan_type"] = ",".join(scan_types)
                if policy_only:
                    params["violates_policy"] = "true"

                path = f"/appsec/v2/applications/{guid}/findings"
                if sandbox:
                    params["context"] = sandbox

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

                # Filter by minimum severity
                filtered = [
                    f for f in all_findings
                    if f.get("finding_details", {}).get("severity", 0) >= min_sev
                ]

                report = build_remediation_report(guid, filtered, fmt)
                return _ok(report)

            # ── XML Upload API ────────────────────────────────────────────
            case "upload_file":
                result = upload_client.upload_file(
                    app_id=arguments["app_id"],
                    file_path=arguments["file_path"],
                    sandbox_id=arguments.get("sandbox_id"),
                    save_as=arguments.get("save_as"),
                )
                return _ok(result)

            case "begin_prescan":
                result = upload_client.begin_prescan(
                    app_id=arguments["app_id"],
                    auto_scan=arguments.get("auto_scan", True),
                    sandbox_id=arguments.get("sandbox_id"),
                    scan_all_nonfatal_top_level_modules=arguments.get(
                        "scan_all_nonfatal_top_level_modules", False
                    ),
                )
                return _ok(result)

            case "get_build_status":
                result = upload_client.get_build_info(
                    app_id=arguments["app_id"],
                    sandbox_id=arguments.get("sandbox_id"),
                )
                return _ok(result)

            case "get_prescan_results":
                result = upload_client.get_prescan_results(
                    app_id=arguments["app_id"],
                    sandbox_id=arguments.get("sandbox_id"),
                )
                return _ok(result)

            case "begin_scan":
                result = upload_client.begin_scan(
                    app_id=arguments["app_id"],
                    sandbox_id=arguments.get("sandbox_id"),
                    scan_all_top_level_modules=arguments.get("scan_all_top_level_modules", True),
                )
                return _ok(result)

            case "get_uploaded_files":
                result = upload_client.get_file_list(
                    app_id=arguments["app_id"],
                    sandbox_id=arguments.get("sandbox_id"),
                )
                return _ok(result)

            case _:
                return _err(f"Unknown tool: {name}")

    except ValueError as exc:
        return _err(str(exc))
    except Exception as exc:  # noqa: BLE001
        return _err(f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    import asyncio
    asyncio.run(_serve())


async def _serve() -> None:
    async with stdio_server() as (read, write):
        await app.run(read, write, app.create_initialization_options())


if __name__ == "__main__":
    main()
