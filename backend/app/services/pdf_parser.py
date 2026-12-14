import re
import os
import json
from typing import Optional, List, Dict, Any, Tuple
from pypdf import PdfReader
from sqlalchemy.orm import Session
from app.schemas.vulnerability import VulnerabilityCreate
from app.models.knowledge_base import KnowledgeBaseItem
from app.services.ai_remediation_service import generate_remediation
from app.source_scanner.language_detector import detect_language
from app.services.document_validator import (
    DocumentValidationResult,
    VALID_VAPT_REPORT,
    build_vapt_pipeline_stages,
    classify_vapt_document,
    extract_document_text,
    validate_and_classify_vapt_file,
)

VULNERABILITY_RULES = [
    {
        "name": "SQL Injection",
        "cwe_id": "CWE-89",
        "keywords": [r"\bsql\s*injection\b", r"\bsqli\b", r"\bstructured\s*query\s*language\s*injection\b"],
        "severity": "High",
    },
    {
        "name": "Cross-Site Scripting (XSS)",
        "cwe_id": "CWE-79",
        "keywords": [r"\bcross-site\s*scripting\b", r"\bcross\s*site\s*scripting\b", r"\bxss\b"],
        "severity": "High",
    },
    {
        "name": "Buffer Overflow",
        "cwe_id": "CWE-120",
        "keywords": [r"\bbuffer\s*overflow\b", r"\bbuffer\s*overrun\b", r"\bstack\s*overflow\b", r"\bheap\s*overflow\b"],
        "severity": "Critical",
    },
    {
        "name": "Hardcoded Credentials",
        "cwe_id": "CWE-798",
        "keywords": [
            r"\bhardcoded\s*credentials?\b",
            r"\bhardcoded\s*passwords?\b",
            r"\bhardcoded\s*(?:secret\s*)?keys?\b",
            r"\bhardcoded\s*tokens?\b",
            r"\bhardcoded\s*secrets?\b",
            r"\bhard-coded\s*(?:credentials?|passwords?|secrets?|keys?|tokens?)\b",
        ],
        "severity": "High",
    },
    {
        "name": "Path Traversal",
        "cwe_id": "CWE-22",
        "keywords": [r"\bpath\s*traversal\b", r"\bdirectory\s*traversal\b", r"\bdot-dot-slash\b"],
        "severity": "High",
    },
    {
        "name": "Insecure Direct Object Reference (IDOR)",
        "cwe_id": "CWE-639",
        "keywords": [
            r"\binsecure\s*direct\s*object\s*reference\b",
            r"\bbroken\s*object\s*level\s*authorization\b",
            r"\bidor\b",
            r"\bbola\b",
            r"\bdirect\s*object\s*reference\b",
        ],
        "severity": "High",
    },
    {
        "name": "Missing Authentication",
        "cwe_id": "CWE-306",
        "keywords": [
            r"\bmissing\s*authentication\b",
            r"\bunauthenticated\s*(?:access|endpoint|admin|api)\b",
            r"\bmissing\s*auth\b",
        ],
        "severity": "Critical",
    },
    {
        "name": "Weak Password Policy",
        "cwe_id": "CWE-521",
        "keywords": [r"\bweak\s*password\s*policy\b", r"\bweak\s*passwords?\b"],
        "severity": "Medium",
    },
    {
        "name": "Information Exposure",
        "cwe_id": "CWE-200",
        "keywords": [
            r"\binformation\s*(?:exposure|disclosure|leakage)\b",
            r"\bsensitive\s*data\s*exposure\b",
            r"\bserver\s*version\s*disclosure\b",
            r"\bverbose\s*error(?:s|\s*messages)?\b",
            r"\bstack\s*trace\s*(?:exposure|leakage|disclosure)\b",
        ],
        "severity": "Medium",
    },
    {
        "name": "Missing Security Headers",
        "cwe_id": "CWE-693",
        "keywords": [
            r"\bmissing\s+(?:http\s+)?security\s*headers\b",
            r"\bmissing\s+content-security-policy\b",
            r"\bmissing\s+hsts\b",
        ],
        "severity": "Low",
    },
    {
        "name": "Server-Side Request Forgery (SSRF)",
        "cwe_id": "CWE-918",
        "keywords": [r"\bserver-side\s*request\s*forgery\b", r"\bserver\s*side\s*request\s*forgery\b", r"\bssrf\b"],
        "severity": "Critical",
    },
    {
        "name": "XML External Entity (XXE) Injection",
        "cwe_id": "CWE-611",
        "keywords": [r"\bxml\s*external\s*entity\b", r"\bexternal\s*entity\s*injection\b", r"\bxxe\b"],
        "severity": "High",
    },
    {
        "name": "Command Injection",
        "cwe_id": "CWE-78",
        "keywords": [
            r"\bcommand\s*injection\b",
            r"\bos\s*command\s*injection\b",
            r"\bshell\s*injection\b",
            r"\bexec\s*injection\b",
        ],
        "severity": "Critical",
    },
    {
        "name": "Cross-Site Request Forgery (CSRF)",
        "cwe_id": "CWE-352",
        "keywords": [r"\bcross-site\s*request\s*forgery\b", r"\bcross\s*site\s*request\s*forgery\b", r"\bcsrf\b"],
        "severity": "High",
    },
    {
        "name": "Deserialization of Untrusted Data",
        "cwe_id": "CWE-502",
        "keywords": [
            r"\binsecure\s*deserialization\b",
            r"\buntrusted\s*deserialization\b",
            r"\bdeserialization\s+of\s+untrusted\s+data\b",
        ],
        "severity": "Critical",
    },
    {
        "name": "Open Redirect",
        "cwe_id": "CWE-601",
        "keywords": [r"\bopen\s*redirect\b", r"\bunvalidated\s*redirect\b", r"\bunvalidated\s*url\s*redirection\b"],
        "severity": "Medium",
    },
    {
        "name": "CORS Misconfiguration",
        "cwe_id": "CWE-942",
        "keywords": [r"\bcors\s*misconfiguration\b", r"\bpermissive\s*cors\b", r"\bwildcard\s*access-control-allow-origin\b"],
        "severity": "Medium",
    },
    {
        "name": "Unrestricted File Upload",
        "cwe_id": "CWE-434",
        "keywords": [
            r"\bunrestricted\s*file\s*upload\b",
            r"\bfile\s*upload\s*vulnerability\b",
            r"\barbitrary\s*file\s*upload\b",
        ],
        "severity": "Critical",
    },
    {
        "name": "Broken Session Management",
        "cwe_id": "CWE-384",
        "keywords": [r"\bsession\s*fixation\b", r"\bbroken\s*session\b", r"\bsession\s*hijacking\b"],
        "severity": "High",
    },
    {
        "name": "Cleartext Transmission of Sensitive Information",
        "cwe_id": "CWE-319",
        "keywords": [r"\bcleartext\s*transmission\b", r"\bunencrypted\s*channel\b", r"\bmissing\s*tls\b", r"\bmissing\s*ssl\b"],
        "severity": "Medium",
    },
    {
        "name": "LDAP Injection",
        "cwe_id": "CWE-90",
        "keywords": [r"\bldap\s*injection\b", r"\blightweight\s*directory\s*access\s*protocol\s*injection\b"],
        "severity": "High",
    },
    {
        "name": "Clickjacking",
        "cwe_id": "CWE-1021",
        "keywords": [r"\bclickjacking\b", r"\bui\s*redressing\b"],
        "severity": "Low",
    },
    {
        "name": "Improper Input Validation",
        "cwe_id": "CWE-20",
        "keywords": [r"\bimproper\s*input\s*validation\b", r"\bmissing\s*input\s*sanitization\b", r"\bunvalidated\s*input\b"],
        "severity": "Medium",
    },
    {
        "name": "Vulnerable / Outdated Component",
        "cwe_id": "CWE-1104",
        "keywords": [
            r"\boutdated\s*component\b",
            r"\bvulnerable\s*(?:dependency|component)\b",
            r"\boutdated\s*library\b",
            r"\bthird-party\s*vulnerability\b",
        ],
        "severity": "Medium",
    },
    {
        "name": "Sensitive Data Leakage in Logs",
        "cwe_id": "CWE-532",
        "keywords": [r"\blog\s*leakage\b", r"\bsensitive\s*data\s*in\s*logs\b", r"\bcredential\s*logging\b"],
        "severity": "Low",
    },
    {
        "name": "Server-Side Template Injection (SSTI)",
        "cwe_id": "CWE-1336",
        "keywords": [r"\btemplate\s*injection\b", r"\bserver-side\s*template\s*injection\b", r"\bssti\b"],
        "severity": "Critical",
    },
    {
        "name": "HTTP Request Smuggling",
        "cwe_id": "CWE-444",
        "keywords": [r"\brequest\s*smuggling\b", r"\bhttp\s*desync\b", r"\bhttp\s*request\s*smuggling\b"],
        "severity": "Critical",
    },
    {
        "name": "Mass Assignment",
        "cwe_id": "CWE-915",
        "keywords": [r"\bmass\s*assignment\b", r"\bauto-binding\s*vulnerability\b", r"\binsecure\s*parameter\s*binding\b"],
        "severity": "High",
    },
    {
        "name": "Race Condition / TOCTOU",
        "cwe_id": "CWE-362",
        "keywords": [r"\brace\s*condition\b", r"\btoctou\b", r"\btime-of-check\s*time-of-use\b"],
        "severity": "High",
    },
    {
        "name": "Weak Cryptographic Hashing / Protocol",
        "cwe_id": "CWE-327",
        "keywords": [
            r"\bweak\s*(?:hash|hashing|cryptograph\w*|cipher|tls|ssl)\b",
            r"\bbroken\s*crypto(?:graphy)?\b",
            r"\bweak\s*tls\s*protocol\b",
            r"\bdeprecated\s*(?:tls|ssl)\b",
            r"\bmd5\s*(?:hash|usage|vulnerability)\b",
            r"\bsha1\s*(?:hash|usage|vulnerability)\b",
        ],
        "severity": "High",
    },
    {
        "name": "Insufficient Logging & Monitoring",
        "cwe_id": "CWE-778",
        "keywords": [r"\binsufficient\s*logging\b", r"\bmissing\s*audit\s*trail\b", r"\black\s*of\s*monitoring\b"],
        "severity": "Medium",
    },
    {
        "name": "Subdomain Takeover",
        "cwe_id": "CWE-284",
        "keywords": [r"\bsubdomain\s*takeover\b", r"\bdangling\s*dns\b", r"\bcname\s*takeover\b"],
        "severity": "High",
    },
    {
        "name": "JWT Signature Bypass",
        "cwe_id": "CWE-347",
        "keywords": [r"\bjwt\s*none\s*algorithm\b", r"\bjwt\s*signature\s*bypass\b", r"\bbroken\s*jwt\b"],
        "severity": "Critical",
    },
    {
        "name": "Insecure postMessage Communication",
        "cwe_id": "CWE-942",
        "keywords": [r"\bpostmessage\s*vulnerability\b", r"\bcross-origin\s*postmessage\b"],
        "severity": "Medium",
    },
    {
        "name": "Prototype Pollution",
        "cwe_id": "CWE-1321",
        "keywords": [r"\bprototype\s*pollution\b", r"\bobject\s*prototype\s*injection\b", r"(?<!\w)__proto__(?!\w)"],
        "severity": "High",
    },
    {
        "name": "Format String Vulnerability",
        "cwe_id": "CWE-134",
        "keywords": [r"\bformat\s*string\s*vulnerability\b", r"\buncontrolled\s*format\s*string\b"],
        "severity": "High",
    },
    {
        "name": "Integer Overflow",
        "cwe_id": "CWE-190",
        "keywords": [r"\binteger\s*overflow\b", r"\barithmetic\s*overflow\b", r"\binteger\s*underflow\b"],
        "severity": "High",
    },
    {
        "name": "Broken Function Level Authorization",
        "cwe_id": "CWE-285",
        "keywords": [r"\bbroken\s*function\s*level\s*authorization\b", r"\bbfla\b", r"\badmin\s*endpoint\s*exposure\b"],
        "severity": "High",
    },
    {
        "name": "HTTP Parameter Pollution (HPP)",
        "cwe_id": "CWE-235",
        "keywords": [r"\bhttp\s*parameter\s*pollution\b", r"\bparameter\s*pollution\b", r"\bhpp\b"],
        "severity": "Medium",
    },
    {
        "name": "Insecure Randomness / PRNG",
        "cwe_id": "CWE-330",
        "keywords": [r"\binsecure\s*randomness\b", r"\bweak\s*prng\b", r"\bpredictable\s*token\b"],
        "severity": "Medium",
    },
    {
        "name": "Active Debug Code / Debug Configuration",
        "cwe_id": "CWE-489",
        "keywords": [r"\bactive\s*debug\s*code\b", r"\bdebug\s*mode\s*enabled\b", r"\bdebug\s*configuration\b"],
        "severity": "Medium",
    },
]

RULE_BY_CWE = {r["cwe_id"].upper(): r for r in VULNERABILITY_RULES}

SOURCE_FILE_REGEX = re.compile(
    r"(?<![A-Za-z0-9_./\\])([A-Za-z0-9_\-./\\]+\.(?:py|js|jsx|ts|tsx|java|c|cpp|h|hpp|go|rb|php|html|cs|sh|json|xml|yaml|yml))(?![A-Za-z0-9_])"
)
EXPLICIT_LINE_REGEX = re.compile(
    r"(?i)(?:\b(?:line|ln)\s*(?:number)?\s*[:#]?\s*(\d+)\b|\bL\s*:\s*(\d+)\b|\.(?:py|js|jsx|ts|tsx|java|c|cpp|h|hpp|go|rb|php|html|cs|sh|json|xml|yaml|yml):(\d+)\b)"
)
CVE_REGEX = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
CWE_REGEX = re.compile(r"\b(CWE-\d+)\b", re.IGNORECASE)

# Explicit finding block headers (matches real VAPT report formats)
FINDING_HEADER_REGEX = re.compile(
    r"(?im)^[ \t]*(?:"
    r"(?:Finding|Vulnerability|Issue)\s*(?:#\s*)?\d+\s*[:\-–—]\s*(?P<title1>[^\n]+)"
    r"|VAPT-\d+\s*[—\-–:]\s*(?P<title2>[^\n]+)"
    r"|(?:Issue|Vulnerability)\s*:\s*(?P<title3>[^\n]+)"
    r"|(?P<num>\d+)\.\s+(?P<title4>[A-Z][^\n]{2,100})"
    r")[ \t]*$"
)

NON_FINDING_SECTION_REGEX = re.compile(
    r"(?im)^[ \t]*(?:\d+\.\s*)?(?:"
    r"Remediation\s+Roadmap|Conclusion|Appendix|References|Disclaimer|"
    r"Scope\s*(?:&|and)\s*Methodology|Executive\s+Summary|Methodology|"
    r"Vulnerability\s+Severity\s+Summary"
    r")\b.*$"
)

SEVERITY_FIELD_REGEX = re.compile(
    r"(?im)(?:\b(?:Severity|Risk(?:\s+Level|\s+Rating)?)\s*[:\-]\s*(Critical|High|Medium|Low|Informational|Info)\b|^\s*Severity\s*\r?\n\s*(Critical|High|Medium|Low|Informational|Info)\b)"
)

TARGET_FIELD_REGEX = re.compile(
    r"(?im)(?:\b(?:Affected\s+(?:Component|File|Endpoint|Target|Service|Header|URL|Host|Asset)|Target\s+File|Vulnerable\s+File|File\s+Path|Location|Endpoint|Target\s+Host)\s*[:\-]\s*(?:\r?\n[ \t]*)?([^\n|]+)|^\s*(?:Affected\s+(?:Component|File|Endpoint|Target|Service|Header|URL|Host|Asset)|Target\s+File|Vulnerable\s+File|File\s+Path)\s*\r?\n[ \t]*([^\n|]+))"
)


def extract_text_from_pdf(file_path: str) -> str:
    """Extracts text from all pages of the given PDF file using pypdf (with PyMuPDF/OCR fallback)."""
    if not os.path.exists(file_path):
        return ""
    text, _, _, _ = extract_document_text(file_path, file_path)
    return text


def _normalize_severity(raw_sev: Optional[str]) -> Optional[str]:
    if not raw_sev:
        return None
    s = raw_sev.strip().lower()
    if s == "informational" or s == "info":
        return "Info"
    if s in ("critical", "high", "medium", "low"):
        return s.capitalize()
    return None


def _looks_like_code(snippet: str) -> bool:
    if not snippet:
        return False
    code_markers = [
        r"\bSELECT\b.+\bFROM\b.+\bWHERE\b",
        r"(?m)^\s*(?:def\s+[A-Za-z_]\w*\s*\(|function\s+[A-Za-z_]\w*\s*\(|(?:public|private)\s+class\s+[A-Za-z_]\w*)",
        r"\.innerHTML\s*=",
        r"\bcursor\.execute\s*\(",
        r"\bPreparedStatement\b",
        r"<\?php",
        r"\b(?:const|let|var)\s+[A-Za-z_]\w*\s*=\s*['\"`]",
    ]
    return any(re.search(pat, snippet) for pat in code_markers)


def enrich_vulnerability_with_ai(vuln: VulnerabilityCreate, db: Session = None, evidence_snippet: str = ""):
    """Enriches extracted vulnerability with KB details and language-specific AI remediation."""
    lang = None
    if vuln.file_name and vuln.file_name != "N/A":
        lang = detect_language(vuln.file_name)
    if not lang and evidence_snippet and _looks_like_code(evidence_snippet):
        lang = detect_language(content=evidence_snippet)

    kb_desc = ""
    kb_rem = ""
    if db and vuln.cwe_id and vuln.cwe_id != "N/A":
        kb_item = db.query(KnowledgeBaseItem).filter(KnowledgeBaseItem.cwe_id.ilike(vuln.cwe_id.strip())).first()
        if not kb_item:
            kb_item = db.query(KnowledgeBaseItem).filter(KnowledgeBaseItem.vulnerability_name.ilike(vuln.vulnerability_name)).first()
        if kb_item:
            kb_desc = kb_item.description or ""
            kb_rem = kb_item.remediation or kb_item.recommendations or ""

    res = generate_remediation(
        vulnerability=vuln.vulnerability_name,
        cwe_id=vuln.cwe_id,
        severity=vuln.severity,
        language=lang,
        file_name=vuln.file_name,
        line_number=vuln.line_number,
        vulnerable_code=evidence_snippet or vuln.evidence or "",
        description=kb_desc,
        kb_remediation=kb_rem
    )

    vuln.language = res.get("language")
    vuln.framework = res.get("framework")
    vuln.why_vulnerable = res.get("why_vulnerable")
    vuln.ai_remediation = res.get("ai_remediation")
    vuln.secure_code = res.get("secure_code")
    vuln.implementation_steps = json.dumps(res.get("implementation_steps", []))
    vuln.verification_steps = json.dumps(res.get("verification_steps", []))
    if not vuln.evidence and evidence_snippet:
        vuln.evidence = evidence_snippet
    return vuln


def _strip_remediation_subsection(block_text: str) -> str:
    """Removes the Remediation/Recommendations subsection inside a finding block before rule matching."""
    m = re.search(
        r"(?im)^[ \t]*(?:Recommended\s+Remediation|Remediation(?:\s+Guidelines)?|Secure\s+Coding\s+Recommendations|Recommendations)\s*:?[ \t]*$",
        block_text
    )
    if not m:
        m = re.search(r"(?im)^[ \t]*(?:Recommended\s+Remediation|Remediation)\s*:", block_text)
    return block_text[:m.start()] if m else block_text


def _strip_non_finding_sections(full_text: str) -> str:
    """Removes non-finding sections (Executive Summary narrative, Methodology, Roadmap, Conclusion)."""
    lines = full_text.splitlines()
    kept = []
    skip_mode = False
    section_start_re = re.compile(
        r"(?im)^\s*(?:\d+\.\s*)?(?:Executive\s+Summary|Scope\s*(?:&|and)\s*Methodology|Methodology|Remediation\s+Roadmap|Conclusion|Appendix|References)\b"
    )
    finding_resume_re = re.compile(
        r"(?im)^\s*(?:(?:\d+\.\s*)?(?:Detailed\s+Findings|Vulnerability\s+Findings|Findings\s+Summary)|Finding\s*#?\d+|VAPT-\d+)"
    )
    for line in lines:
        if finding_resume_re.match(line):
            skip_mode = False
        elif section_start_re.match(line):
            skip_mode = True
            continue
        if not skip_mode:
            kept.append(line)
    return "\n".join(kept)


def _extract_location_and_line(block_text: str, report_name: str) -> Tuple[str, Optional[int]]:
    """Extracts the target file/endpoint/location and explicit line number from a finding block."""
    file_name = "N/A"
    line_number: Optional[int] = None

    # 1. Explicit line number matches
    for m in EXPLICIT_LINE_REGEX.finditer(block_text):
        num_str = m.group(1) or m.group(2) or m.group(3)
        if num_str:
            val = int(num_str)
            if val > 0:
                line_number = val
                break

    # 2. Explicit target/location label
    target_match = TARGET_FIELD_REGEX.search(block_text)
    if target_match:
        raw_target = (target_match.group(1) or target_match.group(2) or "").strip()
        # Clean inline line suffixes like "app/core/database.py line: 45" or "Dashboard.jsx:112"
        src_in_target = SOURCE_FILE_REGEX.search(raw_target)
        if src_in_target and "http://" not in raw_target.lower() and "https://" not in raw_target.lower():
            candidate = src_in_target.group(1)
            if candidate.lower() != os.path.basename(report_name).lower():
                file_name = candidate
        elif raw_target and raw_target.lower() not in ("n/a", "none", "unknown"):
            # Trim trailing metadata like "Severity: ..." if extracted on same line
            cleaned = re.split(r"\s+\b(?:Severity|CWE|CVE|Status|CVSS)\b\s*:", raw_target, maxsplit=1)[0].strip()
            if cleaned:
                file_name = cleaned[:160]

    # 3. Fallback to source filename regex inside the finding block (ignoring URLs and report filename)
    if file_name == "N/A":
        report_base = os.path.basename(report_name).lower()
        text_no_urls = re.sub(r"https?://\S+", " ", block_text)
        for m in SOURCE_FILE_REGEX.finditer(text_no_urls):
            fn = m.group(1)
            if fn.lower() not in (report_name.lower(), report_base, "report.pdf", "vapt_report.pdf"):
                file_name = fn
                break

    return file_name, line_number


def _match_rule_in_text(text: str) -> Optional[Dict[str, Any]]:
    """Matches a single primary vulnerability rule in the given text (CWE priority, then word-bound keywords)."""
    cwe_match = CWE_REGEX.search(text)
    if cwe_match:
        cwe_id = cwe_match.group(1).upper()
        if cwe_id in RULE_BY_CWE:
            return RULE_BY_CWE[cwe_id]

    for rule in VULNERABILITY_RULES:
        for kw in rule["keywords"]:
            if re.search(kw, text, re.IGNORECASE):
                return rule
    return None


SECTION_HEADING_TITLES = re.compile(
    r"^(?:findings?\s+summary|summary\s+of\s+findings|detailed\s+(?:security\s+)?findings|vulnerability\s+findings|executive\s+summary|scope\s*(?:&|and)\s*methodology|remediation\s+roadmap|conclusion|appendix|references)\b",
    re.IGNORECASE,
)


def _extract_structured_finding_blocks(full_text: str) -> List[Tuple[str, str]]:
    """
    Splits a VAPT report into structured (heading_title, block_body) finding blocks.
    Returns empty list if no explicit finding block structure is detected.
    """
    matches = []
    for m in FINDING_HEADER_REGEX.finditer(full_text):
        title = (m.group("title1") or m.group("title2") or m.group("title3") or m.group("title4") or "").strip()
        is_numbered = m.group("num") is not None
        if not title:
            continue
        if SECTION_HEADING_TITLES.match(title):
            continue

        # Look ahead at the next 350 chars to verify numbered lines ("1. Title") are actual findings
        lookahead = full_text[m.end(): m.end() + 350]
        if is_numbered:
            has_finding_meta = bool(
                re.search(r"(?im)\b(?:CWE-\d+|CWE\s*ID|Severity|CVSS|Location|Affected\s+(?:Component|File|Endpoint|Target))\b", lookahead)
            )
            if not has_finding_meta:
                continue
        elif m.group("title3") is not None:
            # Bare "Issue: X" or "Vulnerability: X" must have Severity or CWE nearby
            window = full_text[max(0, m.start() - 200): m.end() + 350]
            if not re.search(r"(?im)\b(?:CWE-\d+|Severity)\b", window):
                continue

        matches.append((m.start(), m.end(), title))

    if not matches:
        return []

    blocks: List[Tuple[str, str]] = []
    for idx, (start, end, title) in enumerate(matches):
        next_start = matches[idx + 1][0] if idx + 1 < len(matches) else len(full_text)
        body = full_text[start:next_start]

        # Stop before non-finding trailing sections (e.g. Remediation Roadmap, Conclusion)
        sec_stop = NON_FINDING_SECTION_REGEX.search(body[len(title):])
        if sec_stop:
            body = body[: len(title) + sec_stop.start()]

        # If this header was "Issue: X" preceded closely by "Target File: ...", include preceding 180 chars of metadata
        if start > 0 and re.match(r"(?im)^[ \t]*(?:Issue|Vulnerability)\s*:", full_text[start:end]):
            prefix_start = max(0, start - 180)
            prefix = full_text[prefix_start:start]
            if re.search(r"(?im)\b(?:Target\s+File|Location|Affected)\b", prefix):
                body = prefix + body

        blocks.append((title, body))

    return blocks


def _has_vapt_context(full_text: str) -> bool:
    """
    Determines whether an unstructured document actually represents a VAPT / security scan report.
    Requires at least two independent security-assessment signals so general PDFs/books never trigger.
    """
    signals = 0
    if re.search(r"\b(?:vulnerability\s+assessment|penetration\s+test(?:ing)?|vapt|security\s+assessment|security\s+scan\s+report|owasp\s+wstg)\b", full_text, re.IGNORECASE):
        signals += 1
    if CWE_REGEX.search(full_text):
        signals += 1
    if CVE_REGEX.search(full_text):
        signals += 1
    if SEVERITY_FIELD_REGEX.search(full_text):
        signals += 1
    if re.search(r"\bCVSS(?:\s+v?\d+(?:\.\d+)?)?\s*(?:Score)?\s*[:\d]", full_text, re.IGNORECASE):
        signals += 1
    if TARGET_FIELD_REGEX.search(full_text):
        signals += 1
    return signals >= 2


def _has_local_finding_evidence(window_text: str) -> bool:
    """Verifies that a candidate match in an unstructured report has real finding metadata nearby."""
    return bool(
        CWE_REGEX.search(window_text)
        or CVE_REGEX.search(window_text)
        or SEVERITY_FIELD_REGEX.search(window_text)
        or TARGET_FIELD_REGEX.search(window_text)
        or EXPLICIT_LINE_REGEX.search(window_text)
        or SOURCE_FILE_REGEX.search(re.sub(r"https?://\S+", " ", window_text))
    )


def _resolve_kb_metadata(db: Optional[Session], cwe_id: str, default_name: str, report_severity: Optional[str], default_severity: str) -> Tuple[str, str]:
    """Resolves canonical vulnerability name and severity, ALWAYS preserving report_severity when present."""
    vuln_name = default_name
    kb_severity = None
    if db and cwe_id and cwe_id != "N/A":
        kb_entry = db.query(KnowledgeBaseItem).filter(KnowledgeBaseItem.cwe_id.ilike(cwe_id)).first()
        if not kb_entry:
            kb_entry = db.query(KnowledgeBaseItem).filter(KnowledgeBaseItem.vulnerability_name.ilike(default_name)).first()
        if kb_entry:
            vuln_name = kb_entry.vulnerability_name or default_name
            kb_severity = kb_entry.severity

    final_severity = report_severity or kb_severity or default_severity or "Medium"
    return vuln_name, final_severity


def _extract_evidence_from_block(block_text: str) -> str:
    """Extracts authentic Evidence or Description text from a finding block."""
    ev_match = re.search(r"(?is)\bEvidence\s*:\s*(.+?)(?:\n\s*(?:Finding|Remediation|Recommended|CWE|Severity|Affected|Status)\b|\Z)", block_text)
    if ev_match:
        return ev_match.group(1).strip()[:500]
    desc_match = re.search(r"(?is)\bDescription\s*:\s*(.+?)(?:\n\s*(?:Finding|Potential\s+Impact|Remediation|Recommended|OWASP)\b|\Z)", block_text)
    if desc_match:
        return desc_match.group(1).strip()[:500]
    return block_text.strip()[:400]


def _deduplicate_vulnerabilities(vulns: List[VulnerabilityCreate]) -> List[VulnerabilityCreate]:
    """Deduplicates findings across summary tables and detailed sections, preferring concrete locations."""
    deduped: List[VulnerabilityCreate] = []
    seen_exact = set()
    concrete_cwes = set()
    concrete_names = set()

    for v in vulns:
        if v.file_name and v.file_name != "N/A":
            if v.cwe_id and v.cwe_id != "N/A":
                concrete_cwes.add(v.cwe_id.upper())
            concrete_names.add(v.vulnerability_name.lower())

    for v in vulns:
        cwe_key = (v.cwe_id or "N/A").upper()
        file_key = (v.file_name or "N/A").lower()
        line_key = v.line_number if (v.line_number and v.line_number > 0) else None

        # Skip vague N/A duplicate if we already have a concrete location for the same vulnerability
        if file_key == "n/a" and ((cwe_key != "N/A" and cwe_key in concrete_cwes) or v.vulnerability_name.lower() in concrete_names):
            continue

        exact_key = (cwe_key, v.vulnerability_name.lower(), file_key, line_key)
        if exact_key in seen_exact:
            continue
        seen_exact.add(exact_key)
        deduped.append(v)

    return deduped


def parse_vapt_content(full_text: str, report_name: str, db: Session = None) -> List[VulnerabilityCreate]:
    """
    Authentic, context-aware VAPT report parser shared across PDF, DOCX, TXT, and OCR images.
    Never fabricates default vulnerabilities, fake filenames, or fake line numbers.
    Returns [] if the document contains no genuine vulnerability findings.
    """
    if not full_text or not full_text.strip():
        return []

    vulnerabilities: List[VulnerabilityCreate] = []

    # Tier 1: Structured Finding Block Extraction
    blocks = _extract_structured_finding_blocks(full_text)
    if blocks:
        for title, block_body in blocks:
            analysis_scope = _strip_remediation_subsection(block_body)
            cwe_match = CWE_REGEX.search(analysis_scope)
            explicit_cwe = cwe_match.group(1).upper() if cwe_match else None

            sev_match = SEVERITY_FIELD_REGEX.search(analysis_scope)
            report_severity = _normalize_severity(sev_match.group(1)) if sev_match else None

            rule = None
            if explicit_cwe and explicit_cwe in RULE_BY_CWE:
                rule = RULE_BY_CWE[explicit_cwe]
            else:
                # Match title first, then full non-remediation scope
                rule = _match_rule_in_text(title) or _match_rule_in_text(analysis_scope)

            if rule:
                cwe_id = explicit_cwe or rule["cwe_id"]
                vuln_name, severity = _resolve_kb_metadata(
                    db, cwe_id, rule["name"], report_severity, rule["severity"]
                )
            elif explicit_cwe or report_severity:
                cwe_id = explicit_cwe or "N/A"
                clean_title = re.sub(r"\s*\(?\bCWE-\d+\b\)?", "", title, flags=re.IGNORECASE).strip(" -–—:")
                vuln_name, severity = _resolve_kb_metadata(
                    db, cwe_id, clean_title or title, report_severity, "Medium"
                )
            else:
                continue

            file_name, line_number = _extract_location_and_line(analysis_scope, report_name)
            cve_match = CVE_REGEX.search(analysis_scope)
            cve_id = cve_match.group(1).upper() if cve_match else None
            evidence = _extract_evidence_from_block(analysis_scope)

            vuln = VulnerabilityCreate(
                report_name=report_name,
                vulnerability_name=vuln_name,
                severity=severity,
                cwe_id=cwe_id,
                file_name=file_name,
                line_number=line_number,
                cve_id=cve_id,
                evidence=evidence,
            )
            vulnerabilities.append(vuln)

    # Tier 2: Unstructured VAPT Report Extraction (strictly gated by VAPT context + local evidence)
    if not vulnerabilities and _has_vapt_context(full_text):
        filtered_text = _strip_non_finding_sections(full_text)
        for rule in VULNERABILITY_RULES:
            cwe_pattern = re.compile(rf"\b{rule['cwe_id']}\b", re.IGNORECASE)
            match_indices = [m.start() for m in cwe_pattern.finditer(filtered_text)]
            if not match_indices:
                for kw in rule["keywords"]:
                    match_indices.extend(m.start() for m in re.finditer(kw, filtered_text, re.IGNORECASE))

            for start_idx in match_indices:
                w_start = max(0, start_idx - 250)
                w_end = min(len(filtered_text), start_idx + 350)
                window = filtered_text[w_start:w_end]
                if not _has_local_finding_evidence(window):
                    continue

                sev_match = SEVERITY_FIELD_REGEX.search(window)
                report_severity = _normalize_severity(sev_match.group(1)) if sev_match else None
                vuln_name, severity = _resolve_kb_metadata(
                    db, rule["cwe_id"], rule["name"], report_severity, rule["severity"]
                )
                file_name, line_number = _extract_location_and_line(window, report_name)
                cve_match = CVE_REGEX.search(window)
                cve_id = cve_match.group(1).upper() if cve_match else None

                vulnerabilities.append(VulnerabilityCreate(
                    report_name=report_name,
                    vulnerability_name=vuln_name,
                    severity=severity,
                    cwe_id=rule["cwe_id"],
                    file_name=file_name,
                    line_number=line_number,
                    cve_id=cve_id,
                    evidence=window.strip(),
                ))

    vulnerabilities = _deduplicate_vulnerabilities(vulnerabilities)
    for v in vulnerabilities:
        enrich_vulnerability_with_ai(v, db, v.evidence or "")

    return vulnerabilities


def parse_vapt_pdf(file_path: str, report_name: str, db: Session = None) -> list[VulnerabilityCreate]:
    """Parses a PDF VAPT report authentically without fabricated fallback findings."""
    full_text = extract_text_from_pdf(file_path)
    return parse_vapt_content(full_text, report_name, db=db)


def parse_vapt_docx(file_path: str, report_name: str, db: Session = None) -> list[VulnerabilityCreate]:
    """Parses a DOCX VAPT report authentically without fabricated fallback findings."""
    import docx
    if not os.path.exists(file_path):
        return []

    try:
        doc = docx.Document(file_path)
        parts = [para.text for para in doc.paragraphs if para.text]
        for table in doc.tables:
            for row in table.rows:
                row_text = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())
                if row_text:
                    parts.append(row_text)
        full_text = "\n".join(parts)
    except Exception as e:
        print(f"Error opening DOCX: {e}")
        return []

    return parse_vapt_content(full_text, report_name, db=db)


def parse_vapt_image(file_path: str, report_name: str, db: Session = None) -> list[VulnerabilityCreate]:
    """Parses an image VAPT report via OCR without fabricating findings from filename or blanks."""
    if not os.path.exists(file_path):
        return []

    full_text = ""
    try:
        from PIL import Image
        img = Image.open(file_path)
        try:
            import pytesseract
            full_text = pytesseract.image_to_string(img)
        except Exception:
            full_text = ""
    except Exception as e:
        print(f"Error reading image file: {e}")
        return []

    return parse_vapt_content(full_text, report_name, db=db)


def parse_vapt_text(content_or_path: str, report_name: str, db: Session = None) -> list[VulnerabilityCreate]:
    """Parses plain text VAPT report from file path or raw string without fabricated fallback findings."""
    full_text = content_or_path
    if os.path.exists(content_or_path):
        try:
            with open(content_or_path, "r", encoding="utf-8", errors="ignore") as f:
                full_text = f.read()
        except Exception:
            pass

    return parse_vapt_content(full_text, report_name, db=db)
