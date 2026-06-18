"""
Remediation report builder.

Takes raw Veracode findings and produces either a Markdown narrative
or a structured JSON report with fix recommendations per vulnerability.
"""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any


_SEVERITY_LABEL = {
    0: "Informational",
    1: "Very Low",
    2: "Low",
    3: "Medium",
    4: "High",
    5: "Very High",
}

# CWE → remediation guidance (covers the most common Veracode findings)
_CWE_GUIDANCE: dict[int, dict[str, str]] = {
    89: {
        "name": "SQL Injection",
        "description": "User-controlled input is concatenated into a SQL query without sanitization.",
        "remediation": (
            "Use parameterized queries or prepared statements. "
            "Never concatenate user input into SQL strings. "
            "Apply an ORM that handles escaping automatically."
        ),
        "references": "OWASP A03:2021 – Injection | CWE-89",
    },
    79: {
        "name": "Cross-Site Scripting (XSS)",
        "description": "Untrusted data is written to a web page without proper output encoding.",
        "remediation": (
            "HTML-encode all user-controlled output. "
            "Use a templating engine that auto-escapes by default. "
            "Implement Content-Security-Policy headers."
        ),
        "references": "OWASP A03:2021 – Injection | CWE-79",
    },
    22: {
        "name": "Path Traversal",
        "description": "User input is used to construct a filesystem path, allowing directory traversal.",
        "remediation": (
            "Validate and canonicalize paths before use. "
            "Use allowlists for permitted directories. "
            "Never pass raw user input to file API calls."
        ),
        "references": "OWASP A01:2021 – Broken Access Control | CWE-22",
    },
    78: {
        "name": "OS Command Injection",
        "description": "User-supplied input is included in a shell command without sanitization.",
        "remediation": (
            "Avoid shell invocation where possible; use language-native APIs instead. "
            "If shell calls are required, use allowlists and never interpolate user data into command strings."
        ),
        "references": "OWASP A03:2021 – Injection | CWE-78",
    },
    327: {
        "name": "Broken or Risky Cryptographic Algorithm",
        "description": "The application uses a cryptographic algorithm that is considered weak (e.g., MD5, SHA-1, DES).",
        "remediation": (
            "Replace weak algorithms with current standards: AES-256 for symmetric encryption, "
            "SHA-256 or SHA-3 for hashing, RSA-2048+ or ECDSA-P256+ for asymmetric operations."
        ),
        "references": "OWASP A02:2021 – Cryptographic Failures | CWE-327",
    },
    330: {
        "name": "Insufficient Random Values",
        "description": "A predictable pseudo-random number generator is used for security-sensitive operations.",
        "remediation": (
            "Use cryptographically secure RNG: secrets module (Python), "
            "SecureRandom (Java), crypto.randomBytes (Node.js), etc."
        ),
        "references": "OWASP A02:2021 – Cryptographic Failures | CWE-330",
    },
    502: {
        "name": "Deserialization of Untrusted Data",
        "description": "The application deserializes data from an untrusted source, enabling remote code execution.",
        "remediation": (
            "Avoid deserializing data from untrusted sources. "
            "If unavoidable, use allowlist deserialization, sign/verify serialized data, "
            "and run deserialization in a sandboxed environment."
        ),
        "references": "OWASP A08:2021 – Software and Data Integrity Failures | CWE-502",
    },
    798: {
        "name": "Hard-coded Credentials",
        "description": "Credentials (passwords, API keys, tokens) are embedded directly in source code.",
        "remediation": (
            "Remove hard-coded credentials immediately. "
            "Store secrets in environment variables, secrets managers (Vault, AWS Secrets Manager, etc.), "
            "and rotate any exposed credentials."
        ),
        "references": "OWASP A07:2021 – Identification and Authentication Failures | CWE-798",
    },
    311: {
        "name": "Missing Encryption of Sensitive Data",
        "description": "Sensitive data is stored or transmitted without encryption.",
        "remediation": (
            "Encrypt sensitive data at rest (AES-256) and in transit (TLS 1.2+). "
            "Never store plaintext passwords—use bcrypt, scrypt, or Argon2."
        ),
        "references": "OWASP A02:2021 – Cryptographic Failures | CWE-311",
    },
    601: {
        "name": "Open Redirect",
        "description": "User-controlled URL is used in a redirect without validation.",
        "remediation": (
            "Validate redirect targets against an allowlist of trusted domains. "
            "Avoid passing raw URLs as redirect parameters; use indirect references instead."
        ),
        "references": "OWASP A01:2021 – Broken Access Control | CWE-601",
    },
    200: {
        "name": "Information Exposure",
        "description": "The application leaks sensitive information through error messages, logs, or responses.",
        "remediation": (
            "Suppress stack traces and detailed error messages in production. "
            "Implement generic error pages. "
            "Audit logging output to ensure no PII or secrets are written."
        ),
        "references": "OWASP A09:2021 – Security Logging and Monitoring Failures | CWE-200",
    },
    918: {
        "name": "Server-Side Request Forgery (SSRF)",
        "description": "The server fetches a URL supplied or influenced by user input.",
        "remediation": (
            "Validate and allowlist target URLs/IPs. "
            "Block requests to metadata endpoints (169.254.169.254, etc.) and internal ranges. "
            "Use an egress proxy that enforces allowlists."
        ),
        "references": "OWASP A10:2021 – SSRF | CWE-918",
    },
}

_DEFAULT_GUIDANCE = {
    "name": "Unknown Vulnerability",
    "description": "Refer to the CWE database for a description of this vulnerability class.",
    "remediation": (
        "Review the finding details and consult the relevant CWE entry at https://cwe.mitre.org/. "
        "Apply the principle of least privilege, validate all inputs, and follow secure coding guidelines."
    ),
    "references": "https://cwe.mitre.org/",
}


def _guidance(cwe_id: int) -> dict[str, str]:
    return _CWE_GUIDANCE.get(cwe_id, {**_DEFAULT_GUIDANCE, "name": f"CWE-{cwe_id}"})


def _group_findings(findings: list[dict[str, Any]]) -> dict[int, dict[int, list[dict]]]:
    """Return findings[severity][cwe_id] = [finding, ...]"""
    grouped: dict[int, dict[int, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for f in findings:
        details = f.get("finding_details", {})
        sev = details.get("severity", 0)
        cwe = details.get("cwe", {}).get("id", 0)
        grouped[sev][cwe].append(f)
    return grouped


def _build_markdown(app_guid: str, findings: list[dict[str, Any]]) -> str:
    lines: list[str] = [
        f"# Veracode Remediation Report",
        f"",
        f"**Application GUID:** `{app_guid}`  ",
        f"**Total findings analysed:** {len(findings)}",
        f"",
    ]

    if not findings:
        lines.append("_No findings matched the requested filters._")
        return "\n".join(lines)

    grouped = _group_findings(findings)

    for sev in sorted(grouped.keys(), reverse=True):
        sev_label = _SEVERITY_LABEL.get(sev, str(sev))
        sev_count = sum(len(v) for v in grouped[sev].values())
        lines += [
            f"---",
            f"## Severity {sev} – {sev_label} ({sev_count} finding{'s' if sev_count != 1 else ''})",
            f"",
        ]

        for cwe_id, flist in sorted(grouped[sev].items(), key=lambda x: -len(x[1])):
            guide = _guidance(cwe_id)
            lines += [
                f"### CWE-{cwe_id}: {guide['name']} ({len(flist)} finding{'s' if len(flist) != 1 else ''})",
                f"",
                f"**Description:** {guide['description']}",
                f"",
                f"**Recommended Fix:**",
                f"> {guide['remediation']}",
                f"",
                f"**References:** {guide['references']}",
                f"",
                f"**Affected Locations:**",
                f"",
            ]

            for f in flist:
                details = f.get("finding_details", {})
                ftype = f.get("scan_type", "UNKNOWN")
                issue_id = f.get("issue_id", "?")
                file_path = details.get("file_path", "N/A")
                line = details.get("file_line_number", "?")
                procedure = details.get("procedure", "")
                status = f.get("finding_status", {}).get("status", "OPEN")

                location = f"`{file_path}:{line}`" if file_path != "N/A" else "N/A"
                proc_info = f" — `{procedure}`" if procedure else ""
                lines.append(
                    f"- **#{issue_id}** [{ftype}] {location}{proc_info} _{status}_"
                )

            lines.append("")

    lines += [
        "---",
        "## Next Steps",
        "",
        "1. Prioritise **Very High** and **High** severity findings that violate the security policy.",
        "2. Apply the recommended fixes per CWE category above.",
        "3. Re-scan the application after remediation to confirm closure.",
        "4. Use Veracode annotations (`annotate_finding` tool) to track mitigation status.",
        "",
        "_Report generated by veracode-mcp._",
    ]

    return "\n".join(lines)


def _build_json(app_guid: str, findings: list[dict[str, Any]]) -> str:
    grouped = _group_findings(findings)
    report: dict[str, Any] = {
        "app_guid": app_guid,
        "total_findings": len(findings),
        "severities": [],
    }

    for sev in sorted(grouped.keys(), reverse=True):
        sev_block: dict[str, Any] = {
            "severity": sev,
            "label": _SEVERITY_LABEL.get(sev, str(sev)),
            "count": sum(len(v) for v in grouped[sev].values()),
            "vulnerability_classes": [],
        }

        for cwe_id, flist in sorted(grouped[sev].items(), key=lambda x: -len(x[1])):
            guide = _guidance(cwe_id)
            cwe_block: dict[str, Any] = {
                "cwe_id": cwe_id,
                "name": guide["name"],
                "description": guide["description"],
                "remediation": guide["remediation"],
                "references": guide["references"],
                "finding_count": len(flist),
                "findings": [],
            }

            for f in flist:
                details = f.get("finding_details", {})
                cwe_block["findings"].append({
                    "issue_id": f.get("issue_id"),
                    "scan_type": f.get("scan_type"),
                    "status": f.get("finding_status", {}).get("status"),
                    "violates_policy": f.get("violates_policy"),
                    "file_path": details.get("file_path"),
                    "line": details.get("file_line_number"),
                    "procedure": details.get("procedure"),
                    "attack_vector": details.get("attack_vector"),
                    "exploitability": details.get("exploitability"),
                })

            sev_block["vulnerability_classes"].append(cwe_block)

        report["severities"].append(sev_block)

    return json.dumps(report, indent=2)


def build_remediation_report(
    app_guid: str,
    findings: list[dict[str, Any]],
    fmt: str = "markdown",
) -> str:
    if fmt == "json":
        return _build_json(app_guid, findings)
    return _build_markdown(app_guid, findings)
