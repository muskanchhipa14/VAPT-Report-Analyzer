"""
Strict Document Integrity Validation, Text/OCR Extraction, and Contextual VAPT Classification.

Prevents unrelated documents (academic assignments, textbooks, business reports,
theoretical security articles, raw source code, empty/corrupted/unreadable files)
from entering the VAPT vulnerability extraction pipeline.
"""

from __future__ import annotations

import os
import re
import shutil
import zipfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from pypdf import PdfReader

from app.source_scanner.language_detector import (
    SUPPORTED_EXTENSIONS as SOURCE_CODE_EXTENSIONS_MAP,
    detect_language_from_syntax,
)


# Canonical Classification Outcomes
VALID_VAPT_REPORT = "VALID_VAPT_REPORT"
VALID_SOURCE_CODE = "VALID_SOURCE_CODE"
INVALID_DOCUMENT = "INVALID_DOCUMENT"
UNSUPPORTED_DOCUMENT = "UNSUPPORTED_DOCUMENT"
UNREADABLE_DOCUMENT = "UNREADABLE_DOCUMENT"
INSUFFICIENT_SECURITY_EVIDENCE = "INSUFFICIENT_SECURITY_EVIDENCE"


# Standard Validation Messages (Backend-Enforced)
MSG_INVALID_DOCUMENT = (
    "Document validation failed. The uploaded file does not appear to be a valid VAPT or "
    "Security Assessment Report. Although it may contain security-related terminology, "
    "sufficient evidence of an actual security assessment was not found. "
    "No vulnerability analysis was performed."
)
MSG_EMPTY_FILE = "The uploaded file is empty. Please upload a valid document."
MSG_CORRUPTED_FILE = (
    "The uploaded document is corrupted or could not be processed. Please upload a valid file."
)
MSG_UNSUPPORTED_FORMAT = "The uploaded file format is not supported."
MSG_UNREADABLE_DOCUMENT = (
    "The document could not be reliably processed. Text extraction or OCR did not provide "
    "sufficient readable content for validation."
)
MSG_INSUFFICIENT_EVIDENCE = (
    "The document could not be confidently identified as a genuine VAPT or Security "
    "Assessment Report. Please upload a complete security assessment report."
)
MSG_ZERO_FINDINGS = (
    "No vulnerabilities were identified in the uploaded document based on the available evidence."
)
MSG_SOURCE_CODE_IN_REPORT = (
    "The uploaded file appears to be source code rather than a VAPT report. "
    "Please use the Source Code Scanner workflow for source code security analysis."
)


IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tiff"}
REPORT_DOCUMENT_EXTENSIONS = {".pdf", ".docx", ".txt"} | IMAGE_EXTENSIONS
SOURCE_EXTENSIONS = set(SOURCE_CODE_EXTENSIONS_MAP.keys()) | {".zip"}

# Minimum meaningful alphanumeric characters required for readable validation
MIN_READABLE_ALNUM_CHARS = 40


@dataclass
class ValidationStage:
    stage: str
    label: str
    status: str  # "completed" | "failed" | "skipped"
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage": self.stage,
            "label": self.label,
            "status": self.status,
            "detail": self.detail,
        }


@dataclass
class DocumentValidationResult:
    classification_status: str
    is_valid_vapt_report: bool
    is_source_code: bool = False
    message: str = ""
    reason: str = ""
    extracted_text: str = ""
    extraction_method: str = "none"
    ocr_attempted: bool = False
    ocr_succeeded: bool = False
    has_zero_findings_statement: bool = False
    assessment_indicators: Dict[str, Any] = field(default_factory=dict)
    pipeline_stages: List[Dict[str, Any]] = field(default_factory=list)


def _count_alnum(text: str) -> int:
    return len(re.findall(r"[A-Za-z0-9]", text or ""))


def _find_tesseract_cmd() -> Optional[str]:
    cmd = shutil.which("tesseract")
    if cmd:
        return cmd
    windows_candidates = [
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
    ]
    for path in windows_candidates:
        if os.path.exists(path):
            return path
    return None


def _run_tesseract_ocr_on_image(img) -> Tuple[bool, str]:
    """Attempts local OCR on a PIL Image. Returns (ocr_available_and_ran, extracted_text)."""
    try:
        import pytesseract

        tess_cmd = _find_tesseract_cmd()
        if tess_cmd:
            pytesseract.pytesseract.tesseract_cmd = tess_cmd
        elif os.name == "nt":
            # Tesseract binary is not installed
            return False, ""

        text = pytesseract.image_to_string(img) or ""
        return True, text
    except Exception:
        return False, ""


def build_vapt_pipeline_stages(
    *,
    uploaded: bool = True,
    integrity_ok: bool = False,
    integrity_detail: str = "",
    extraction_ok: bool = False,
    extraction_detail: str = "",
    classification_ok: bool = False,
    classification_detail: str = "",
    evidence_ok: bool = False,
    evidence_detail: str = "",
    analysis_ran: bool = False,
    analysis_detail: str = "",
    kb_ran: bool = False,
    kb_detail: str = "",
    remediation_ran: bool = False,
    remediation_detail: str = "",
    report_ran: bool = False,
    report_detail: str = "",
    failed_at: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Builds transparent, stage-by-stage execution metadata for API & UI reporting."""
    defs = [
        ("upload", "File uploaded successfully", uploaded, "File received by backend"),
        ("integrity", "File integrity validation", integrity_ok, integrity_detail),
        ("extraction", "Text extraction / OCR", extraction_ok, extraction_detail),
        ("classification", "Document classification", classification_ok, classification_detail),
        ("evidence_validation", "Security assessment evidence validation", evidence_ok, evidence_detail),
        ("vulnerability_analysis", "Vulnerability analysis", analysis_ran, analysis_detail),
        ("kb_mapping", "Knowledge-base mapping", kb_ran, kb_detail),
        ("remediation", "Remediation generation", remediation_ran, remediation_detail),
        ("report_generation", "Final report generation", report_ran, report_detail),
    ]
    stages: List[Dict[str, Any]] = []
    past_failure = False
    for key, label, ok, detail in defs:
        if past_failure:
            stages.append(ValidationStage(key, label, "skipped", detail or "Skipped due to validation failure").to_dict())
        elif failed_at == key:
            stages.append(ValidationStage(key, label, "failed", detail or "Validation failed").to_dict())
            past_failure = True
        elif ok:
            stages.append(ValidationStage(key, label, "completed", detail or "Completed").to_dict())
        else:
            stages.append(ValidationStage(key, label, "skipped", detail or "Not executed").to_dict())
    return stages


def _validate_file_integrity(file_path: str, filename: str) -> Tuple[bool, str, str, str]:
    """
    Validates extension, file size, magic bytes / file signature, and structural readability.
    Returns (is_ok, error_classification, error_message, failure_stage).
    """
    if not os.path.exists(file_path):
        return False, INVALID_DOCUMENT, MSG_CORRUPTED_FILE, "integrity"

    file_size = os.path.getsize(file_path)
    if file_size == 0:
        return False, INVALID_DOCUMENT, MSG_EMPTY_FILE, "integrity"

    ext = os.path.splitext((filename or "").lower())[1]

    # Source code uploaded directly to VAPT report endpoint
    if ext in SOURCE_EXTENSIONS:
        return False, VALID_SOURCE_CODE, MSG_SOURCE_CODE_IN_REPORT, "classification"

    if ext not in REPORT_DOCUMENT_EXTENSIONS:
        return (
            False,
            UNSUPPORTED_DOCUMENT,
            f"{MSG_UNSUPPORTED_FORMAT} Only PDF, DOCX, TXT, and Image files (PNG, JPG, JPEG, WEBP, GIF, BMP, TIFF) are supported.",
            "integrity",
        )

    try:
        with open(file_path, "rb") as f:
            head = f.read(64)
    except Exception:
        return False, INVALID_DOCUMENT, MSG_CORRUPTED_FILE, "integrity"

    if not head or len(head.strip()) == 0:
        return False, INVALID_DOCUMENT, MSG_EMPTY_FILE, "integrity"

    # PDF Signature & Structural Integrity
    if ext == ".pdf":
        if b"%PDF-" not in head[:32]:
            return False, INVALID_DOCUMENT, MSG_CORRUPTED_FILE, "integrity"
        try:
            reader = PdfReader(file_path)
            if reader.is_encrypted:
                return (
                    False,
                    UNREADABLE_DOCUMENT,
                    "The uploaded PDF is password-protected or encrypted and cannot be validated.",
                    "extraction",
                )
            if len(reader.pages) == 0:
                return False, INVALID_DOCUMENT, MSG_CORRUPTED_FILE, "integrity"
        except Exception:
            return False, INVALID_DOCUMENT, MSG_CORRUPTED_FILE, "integrity"

    # DOCX Signature & Structural Integrity
    elif ext == ".docx":
        if not head.startswith(b"PK\x03\x04") or not zipfile.is_zipfile(file_path):
            return False, INVALID_DOCUMENT, MSG_CORRUPTED_FILE, "integrity"
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                if "word/document.xml" not in zf.namelist():
                    return False, INVALID_DOCUMENT, MSG_CORRUPTED_FILE, "integrity"
            import docx

            docx.Document(file_path)
        except Exception:
            return False, INVALID_DOCUMENT, MSG_CORRUPTED_FILE, "integrity"

    # TXT Signature / Binary Guard
    elif ext == ".txt":
        try:
            with open(file_path, "rb") as f:
                raw = f.read(4096)
            if b"\x00" in raw:
                return False, INVALID_DOCUMENT, MSG_CORRUPTED_FILE, "integrity"
            if not raw.decode("utf-8", errors="ignore").strip():
                return False, INVALID_DOCUMENT, MSG_EMPTY_FILE, "integrity"
        except Exception:
            return False, INVALID_DOCUMENT, MSG_CORRUPTED_FILE, "integrity"

    # Image Integrity
    elif ext in IMAGE_EXTENSIONS:
        try:
            from PIL import Image

            with Image.open(file_path) as img:
                img.verify()
        except Exception:
            return False, INVALID_DOCUMENT, MSG_CORRUPTED_FILE, "integrity"

    return True, "", "", ""


def extract_document_text(file_path: str, filename: str) -> Tuple[str, str, bool, bool]:
    """
    Extracts readable text from PDF, DOCX, TXT, or Image files.
    Attempts PyMuPDF fallback and local OCR for scanned PDFs / images.
    Returns (text, method, ocr_attempted, ocr_succeeded).
    """
    ext = os.path.splitext((filename or "").lower())[1]
    ocr_attempted = False
    ocr_succeeded = False

    if ext == ".pdf":
        parts: List[str] = []
        method = "pypdf"
        try:
            reader = PdfReader(file_path)
            for page in reader.pages:
                p_txt = page.extract_text() or ""
                if p_txt.strip():
                    parts.append(p_txt)
        except Exception:
            parts = []

        text = "\n".join(parts).strip()

        # Fallback to PyMuPDF if pypdf extracted sparse text
        if _count_alnum(text) < MIN_READABLE_ALNUM_CHARS:
            try:
                import pymupdf

                doc = pymupdf.open(file_path)
                mupdf_parts = []
                for page in doc:
                    t = page.get_text("text") or ""
                    if t.strip():
                        mupdf_parts.append(t)
                mupdf_text = "\n".join(mupdf_parts).strip()
                if _count_alnum(mupdf_text) > _count_alnum(text):
                    text = mupdf_text
                    method = "pymupdf"

                # If still sparse, PDF is likely scanned -> attempt local OCR
                if _count_alnum(text) < MIN_READABLE_ALNUM_CHARS:
                    ocr_attempted = True
                    from PIL import Image
                    import io

                    ocr_parts = []
                    for page in doc:
                        pix = page.get_pixmap(dpi=200)
                        img = Image.open(io.BytesIO(pix.tobytes("png")))
                        ran, page_ocr = _run_tesseract_ocr_on_image(img)
                        if ran and page_ocr.strip():
                            ocr_parts.append(page_ocr)
                    ocr_text = "\n".join(ocr_parts).strip()
                    if _count_alnum(ocr_text) >= MIN_READABLE_ALNUM_CHARS:
                        text = ocr_text
                        method = "ocr_pymupdf_tesseract"
                        ocr_succeeded = True
                doc.close()
            except Exception:
                pass

        return text, method, ocr_attempted, ocr_succeeded

    if ext == ".docx":
        try:
            import docx

            doc = docx.Document(file_path)
            parts: List[str] = []
            # Include section headers/footers where assessment titles/metadata often live
            for section in doc.sections:
                for hdr in (section.header, section.footer):
                    if hdr:
                        for p in hdr.paragraphs:
                            if p.text and p.text.strip():
                                parts.append(p.text.strip())
            for para in doc.paragraphs:
                if para.text and para.text.strip():
                    parts.append(para.text)
            for table in doc.tables:
                for row in table.rows:
                    row_text = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())
                    if row_text:
                        parts.append(row_text)
            return "\n".join(parts), "python-docx", False, False
        except Exception:
            return "", "python-docx", False, False

    if ext == ".txt":
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                return f.read(), "text", False, False
        except Exception:
            return "", "text", False, False

    if ext in IMAGE_EXTENSIONS:
        ocr_attempted = True
        try:
            from PIL import Image

            with Image.open(file_path) as img:
                ran, ocr_text = _run_tesseract_ocr_on_image(img)
                if ran and _count_alnum(ocr_text) >= MIN_READABLE_ALNUM_CHARS:
                    ocr_succeeded = True
                return ocr_text.strip(), "ocr_tesseract", ocr_attempted, ocr_succeeded
        except Exception:
            return "", "ocr_tesseract", ocr_attempted, False

    return "", "none", False, False


# ---------------- Contextual Multi-Indicator VAPT Classifier ---------------- #

IDENTITY_PATTERNS = [
    r"\b(?:vulnerability\s+assessment\s*(?:&|and)\s*penetration\s+test(?:ing)?(?:\s+report)?)\b",
    r"\b(?:vapt\s+(?:security\s+)?(?:assessment\s+)?report)\b",
    r"\b(?:penetration\s+test(?:ing)?\s+report|pentest\s+report)\b",
    r"\b(?:(?:web\s+application|network|infrastructure|api|mobile\s+application|technical|cloud)\s+security\s+assessment(?:\s+report)?)\b",
    r"\b(?:security\s+assessment\s+report|vulnerability\s+assessment\s+report|vulnerability\s+scan\s+report|security\s+audit\s+report)\b",
    r"\b(?:owasp\s+zap\s+(?:scanning\s+)?report|nessus\s+(?:scan\s+)?report|burp\s+suite\s+(?:scan\s+)?report|qualys\s+(?:scan\s+)?report|openvas\s+report)\b",
]

REPORT_METADATA_PATTERNS = [
    r"(?im)^\s*(?:document\s+id|report\s+version|assessment\s+type|assessment\s+date|testing\s+date|testing\s+period|prepared\s+by|prepared\s+for|overall\s+risk\s+rating|classification)\b",
    r"(?im)\b(?:prepared\s+by|prepared\s+for|assessment\s+type|assessment\s+date|testing\s+date|testing\s+period|overall\s+risk\s+rating)\s*[:\-]",
]

SCOPE_LABELED_PATTERNS = [
    r"(?im)\b(?:target\s*(?:system|application|url|host|website|api|network|asset|environment|scope)?|application\s+under\s+test|in[- ]scope\s+assets?|assessment\s+scope|scope\s+of\s+(?:assessment|testing|work)|tested\s+(?:url|host|application|system|assets?))\s*[:\-]\s*\S+",
    r"(?im)^\s*(?:target|scope|affected\s+(?:file|component|endpoint|target|service|header|url|host|asset))\s*$",
    r"(?im)\b(?:affected\s+(?:component|file|endpoint|target|service|header|url|host|asset)|target\s+file|vulnerable\s+file|file\s+path|location|endpoint|target\s+host)\s*[:\-]\s*\S+",
]

CONCRETE_TARGET_PATTERNS = [
    r"https?://[A-Za-z0-9.\-]+(?::\d+)?(?:/\S*)?",
    r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b",
    r"\bport\s+\d{1,5}/(?:tcp|udp)\b",
    r"(?<!\w)/(?:api|v\d+|admin|auth|login|search|profile|reports?|users?)(?:/[A-Za-z0-9_{}.\-]+)*",
]

METHODOLOGY_PATTERNS = [
    r"(?im)\b(?:scope\s*(?:&|and)\s*methodology|testing\s+methodology|assessment\s+methodology|penetration\s+testing\s+methodology|vulnerability\s+assessment\s+methodology)\b",
    r"(?im)^\s*(?:\d+\.\s*)?methodology\b",
    r"\b(?:owasp\s+wstg(?:\s+v[\d.]+)?|ptes|nist\s+sp\s+800-115|osstmm)\b",
    r"\b(?:black[- ]box|gray[- ]box|grey[- ]box|white[- ]box)\s+(?:web\s+application\s+)?(?:vapt|penetration\s+test(?:ing)?|testing|assessment)\b",
    r"\b(?:security\s+assessment\s+was\s+(?:conducted|performed)|penetration\s+test(?:ing)?\s+was\s+(?:conducted|performed)|vulnerability\s+assessment\s+was\s+(?:conducted|performed)|testing\s+was\s+conducted|assessment\s+was\s+carried\s+out)\b",
    r"\b(?:burp\s+suite|owasp\s+zap|nessus|qualys|openvas|nikto|sqlmap|nmap|metasploit|nuclei|acunetix)\b",
    r"\b(?:reconnaissance|endpoint\s+review|input\s+validation\s+testing|authentication\s+and\s+authorization\s+checks|configuration\s+review)\b",
]

STRUCTURED_FINDING_PATTERNS = [
    r"(?im)^\s*(?:finding|vulnerability|issue)\s*(?:#\s*)?\d+\s*[:\-–—]\s*\S+",
    r"(?im)^\s*vapt-\d+\s*[—\-–:]\s*\S+",
    r"(?im)^\s*vapt-\d+\s*$",
    r"(?im)^\s*(?:id\s*\|\s*vulnerability|severity\s+level\s+count\s+status|finding\s+id)\b",
]

FINDING_FIELD_PATTERNS = [
    r"(?im)\b(?:severity|risk(?:\s+level|\s+rating)?)\s*[:\-]\s*(?:critical|high|medium|low|informational|info)\b",
    r"(?im)^\s*severity\s*\r?\n\s*(?:critical|high|medium|low|informational|info)\b",
    r"(?im)\bcvss(?:\s+v\d+(?:\.\d+)?)?(?:\s+base)?(?:\s+score)?\s*[:\-]\s*\d+(?:\.\d+)?",
    r"\bCWE-\d+\b",
    r"\bCVE-\d{4}-\d{4,7}\b",
    r"(?im)\b(?:affected\s+(?:component|file|endpoint|target|service|header|url|host|asset)|target\s+file|vulnerable\s+file|location|endpoint)\s*[:\-]\s*\S+",
    r"(?im)^\s*status\s*[:\r\n]+\s*(?:open|closed|resolved|remediated|confirmed)\b",
]

ZERO_FINDINGS_PATTERNS = [
    r"\bno\s+(?:security\s+)?vulnerabilities\s+(?:were\s+)?(?:identified|found|detected|discovered|observed)\b",
    r"\bzero\s+(?:security\s+)?vulnerabilities\s+(?:were\s+)?(?:identified|found|detected|discovered)\b",
    r"\b0\s+vulnerabilities\s+(?:identified|found|detected|discovered)\b",
    r"\bno\s+(?:critical|high|medium|low|security)\s+(?:findings|issues|weaknesses|vulnerabilities)\s+(?:were\s+)?(?:identified|found|detected)\b",
    r"\btotal\s+(?:findings|vulnerabilities)\s*[:\-]?\s*0\b",
    r"\bno\s+security\s+issues\s+(?:were\s+)?(?:identified|found|detected)\b",
    r"\bassessment\s+(?:concluded|confirmed)\s+(?:that\s+)?no\s+vulnerabilities\b",
    r"\ball\s+(?:tested\s+)?security\s+(?:checks|controls)\s+passed\b",
]

EVIDENCE_PATTERNS = [
    r"(?im)^\s*(?:evidence|proof\s+of\s+concept|poc|reproduction\s+steps|steps\s+to\s+reproduce|command\s+output|plugin\s+output|observed\s+behavior|affected\s+parameter|payload)\s*[:\-]",
    r"\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+/\S+\s+HTTP/1\.[01]\b",
    r"\bHTTP/1\.[01]\s+[1-5]\d{2}\b",
]

REMEDIATION_PATTERNS = [
    r"(?im)^\s*(?:recommended\s+remediation|remediation(?:\s+roadmap|\s+guidelines)?|mitigation|solution|recommendations)\s*[:\-]?",
]

ACADEMIC_COUNTER_PATTERNS = [
    r"(?im)^\s*(?:abstract|literature\s+review|bibliography|exercises|review\s+questions|learning\s+objectives)\b",
    r"(?im)\b(?:submitted\s+by|submitted\s+to|roll\s+no\.?|student\s+id|course\s+(?:name|code|title)|semester|university|department\s+of|faculty\s+of)\b",
    r"\b(?:isbn(?:-1[03])?\s*[:\-]?\s*[\d\-]+|sixth\s+edition|seventh\s+edition|textbook|manuscript|journal\s+of|proceedings\s+of)\b",
    r"\b(?:marksheet|grade\s+card|cgpa|sgpa|marks\s+obtained|total\s+marks)\b",
    r"\b(?:crud\s+operations|entity[- ]relationship\s+diagram|er\s+diagram|use\s+case\s+diagram|system\s+architecture\s+diagram)\b",
    r"(?im)^\s*chapter\s+\d+\b",
    r"(?im)\b(?:what\s+is\s+(?:sql\s+injection|xss|cross-site\s+scripting|owasp|vapt)|types\s+of\s+(?:sql\s+injection|xss|vulnerabilities)|definition\s+of\s+(?:sql\s+injection|xss))\b",
]


def classify_vapt_document(
    text: str,
    filename: str = "",
    *,
    extraction_method: str = "text",
    ocr_attempted: bool = False,
    ocr_succeeded: bool = False,
) -> DocumentValidationResult:
    """
    Contextual multi-indicator classifier that verifies whether extracted document text
    represents a genuine VAPT / Security Assessment Report.
    """
    clean_text = (text or "").strip()
    if not clean_text or _count_alnum(clean_text) < MIN_READABLE_ALNUM_CHARS:
        return DocumentValidationResult(
            classification_status=UNREADABLE_DOCUMENT,
            is_valid_vapt_report=False,
            message=MSG_UNREADABLE_DOCUMENT,
            reason="Insufficient readable text extracted from the document.",
            extracted_text=clean_text,
            extraction_method=extraction_method,
            ocr_attempted=ocr_attempted,
            ocr_succeeded=ocr_succeeded,
        )

    # Reject raw source code placed into a .txt file
    ext = os.path.splitext((filename or "").lower())[1]
    if ext == ".txt":
        detected_code_lang = detect_language_from_syntax(clean_text)
        # Only treat as source code if syntax is clearly code and no VAPT identity header exists
        if detected_code_lang and not any(re.search(p, clean_text[:2500], re.IGNORECASE) for p in IDENTITY_PATTERNS):
            return DocumentValidationResult(
                classification_status=VALID_SOURCE_CODE,
                is_valid_vapt_report=False,
                is_source_code=True,
                message=MSG_SOURCE_CODE_IN_REPORT,
                reason=f"Detected {detected_code_lang} source code syntax instead of a VAPT report.",
                extracted_text=clean_text,
                extraction_method=extraction_method,
                ocr_attempted=ocr_attempted,
                ocr_succeeded=ocr_succeeded,
            )

    head_section = clean_text[:3500]

    # 1. Document Purpose & Identity
    identity_header_hits = sum(1 for p in IDENTITY_PATTERNS if re.search(p, head_section, re.IGNORECASE))
    identity_body_hits = sum(1 for p in IDENTITY_PATTERNS if re.search(p, clean_text, re.IGNORECASE))
    metadata_hits = sum(1 for p in REPORT_METADATA_PATTERNS if re.search(p, head_section))
    has_identity = identity_header_hits >= 1 or (identity_body_hits >= 1 and metadata_hits >= 2)

    # 2. Assessment Scope & Target Identification
    scope_label_hits = sum(1 for p in SCOPE_LABELED_PATTERNS if re.search(p, clean_text))
    concrete_target_hits = sum(1 for p in CONCRETE_TARGET_PATTERNS if re.search(p, clean_text, re.IGNORECASE))
    engagement_target_hit = bool(
        re.search(
            r"(?i)\b(?:assessment|penetration\s+test(?:ing)?|scan|audit)\s+(?:was\s+)?(?:conducted|performed|executed|carried\s+out)\s+(?:on|against|for)\s+(?:the\s+)?[A-Za-z0-9]",
            clean_text,
        )
    )
    has_scope = scope_label_hits >= 1 or (engagement_target_hit and (concrete_target_hits >= 1 or metadata_hits >= 1))

    # 3. Testing Methodology & Activities
    methodology_hits = sum(1 for p in METHODOLOGY_PATTERNS if re.search(p, clean_text))
    has_methodology = methodology_hits >= 1

    # 4. Assessment Observations / Structured Findings OR Zero-Findings Conclusion
    structured_finding_count = 0
    for p in STRUCTURED_FINDING_PATTERNS:
        structured_finding_count += len(re.findall(p, clean_text))

    # Count numbered finding blocks only if they look like finding sections (have metadata nearby)
    for m in re.finditer(r"(?im)^\s*\d+\.\s+[A-Z][^\n]{2,100}$", clean_text):
        lookahead = clean_text[m.end(): m.end() + 350]
        if re.search(r"(?im)\b(?:CWE-\d+|CWE\s*ID\s*[:\-]|Severity\s*[:\-]|CVSS\s*[:\-]|Location\s*[:\-]|Affected\s+(?:Component|File|Endpoint|Target)\s*[:\-])", lookahead):
            structured_finding_count += 1

    finding_field_hits = sum(len(re.findall(p, clean_text)) for p in FINDING_FIELD_PATTERNS)
    has_structured_observations = structured_finding_count >= 1 and finding_field_hits >= 2
    zero_findings_hits = sum(1 for p in ZERO_FINDINGS_PATTERNS if re.search(p, clean_text, re.IGNORECASE))
    has_zero_findings = zero_findings_hits >= 1

    # 5. Risk & Severity Assessment
    risk_hits = len(
        re.findall(
            r"(?im)(?:\b(?:severity|risk(?:\s+level|\s+rating)?|overall\s+risk\s+rating)\s*[:\-]\s*(?:critical|high|medium|low|informational|info)|^\s*severity\s*\r?\n\s*(?:critical|high|medium|low|informational|info)|\bcvss\b)",
            clean_text,
        )
    )
    has_risk = risk_hits >= 1

    # 6. Technical Evidence
    evidence_hits = sum(len(re.findall(p, clean_text)) for p in EVIDENCE_PATTERNS)
    has_technical_evidence = evidence_hits >= 1

    # 7. Remediation Recommendations
    remediation_hits = sum(1 for p in REMEDIATION_PATTERNS if re.search(p, clean_text))
    has_remediation = remediation_hits >= 1

    # Counter-Indicators (academic, textbook, assignment, marksheet, general docs)
    academic_hits = sum(1 for p in ACADEMIC_COUNTER_PATTERNS if re.search(p, clean_text))
    word_count = len(clean_text.split())
    chapter_count = len(re.findall(r"(?im)^\s*chapter\s+\d+\b", clean_text))
    is_textbook_like = chapter_count >= 2 or (academic_hits >= 3 and word_count > 5000)

    indicators = {
        "has_identity": has_identity,
        "identity_header_hits": identity_header_hits,
        "metadata_hits": metadata_hits,
        "has_scope": has_scope,
        "scope_label_hits": scope_label_hits,
        "concrete_target_hits": concrete_target_hits,
        "has_methodology": has_methodology,
        "methodology_hits": methodology_hits,
        "has_structured_observations": has_structured_observations,
        "structured_finding_count": structured_finding_count,
        "finding_field_hits": finding_field_hits,
        "has_zero_findings": has_zero_findings,
        "has_risk": has_risk,
        "has_technical_evidence": has_technical_evidence,
        "has_remediation": has_remediation,
        "academic_counter_hits": academic_hits,
        "is_textbook_like": is_textbook_like,
    }

    # Evaluate relationship-based assessment validity
    # A genuine VAPT report must establish:
    # (1) Assessment Purpose/Identity (or multi-finding tool/assessment structure)
    # (2) Target / Scope Identification (what asset was assessed)
    # (3) Testing Context + Actual Observations OR Explicit Zero-Findings Assessment Conclusion
    # (4) Must NOT be an academic assignment / textbook masquerading via title or keywords
    if is_textbook_like and structured_finding_count < 3:
        return DocumentValidationResult(
            classification_status=INVALID_DOCUMENT,
            is_valid_vapt_report=False,
            message=MSG_INVALID_DOCUMENT,
            reason="Document exhibits textbook or academic manuscript structure rather than a security assessment report.",
            extracted_text=clean_text,
            extraction_method=extraction_method,
            ocr_attempted=ocr_attempted,
            ocr_succeeded=ocr_succeeded,
            assessment_indicators=indicators,
        )

    # Academic assignment check (e.g., assignment titled "VAPT Report" without real assessment structure)
    if academic_hits >= 2 and not (has_structured_observations and has_scope and (has_methodology or concrete_target_hits >= 1)):
        return DocumentValidationResult(
            classification_status=INVALID_DOCUMENT,
            is_valid_vapt_report=False,
            message=MSG_INVALID_DOCUMENT,
            reason="Document contains academic or theoretical cybersecurity indicators without genuine assessment execution evidence.",
            extracted_text=clean_text,
            extraction_method=extraction_method,
            ocr_attempted=ocr_attempted,
            ocr_succeeded=ocr_succeeded,
            assessment_indicators=indicators,
        )

    # Primary VAPT Report Validity Gate
    has_valid_with_findings = (
        (has_identity or (methodology_hits >= 1 and structured_finding_count >= 2))
        and has_scope
        and has_structured_observations
        and (has_methodology or has_risk or metadata_hits >= 1 or has_technical_evidence or has_remediation)
    )

    has_valid_zero_findings = (
        has_identity
        and has_scope
        and has_zero_findings
        and (has_methodology or metadata_hits >= 1 or engagement_target_hit)
    )

    if has_valid_with_findings or has_valid_zero_findings:
        return DocumentValidationResult(
            classification_status=VALID_VAPT_REPORT,
            is_valid_vapt_report=True,
            message="Valid VAPT / Security Assessment Report verified.",
            reason="Document established assessment purpose, target scope, testing context, and authentic observations.",
            extracted_text=clean_text,
            extraction_method=extraction_method,
            ocr_attempted=ocr_attempted,
            ocr_succeeded=ocr_succeeded,
            has_zero_findings_statement=has_zero_findings and not has_structured_observations,
            assessment_indicators=indicators,
        )

    # Distinguish partial/incomplete security-assessment documents from completely unrelated documents
    partial_assessment_signals = sum([
        1 if has_identity else 0,
        1 if has_scope else 0,
        1 if has_methodology else 0,
        1 if has_structured_observations else 0,
        1 if has_zero_findings else 0,
        1 if has_risk else 0,
    ])
    if (has_identity or (partial_assessment_signals >= 2 and academic_hits == 0)):
        return DocumentValidationResult(
            classification_status=INSUFFICIENT_SECURITY_EVIDENCE,
            is_valid_vapt_report=False,
            message=MSG_INSUFFICIENT_EVIDENCE,
            reason="Document references security assessment concepts or headers but lacks complete target scope, methodology, or verifiable assessment observations.",
            extracted_text=clean_text,
            extraction_method=extraction_method,
            ocr_attempted=ocr_attempted,
            ocr_succeeded=ocr_succeeded,
            assessment_indicators=indicators,
        )

    return DocumentValidationResult(
        classification_status=INVALID_DOCUMENT,
        is_valid_vapt_report=False,
        message=MSG_INVALID_DOCUMENT,
        reason="Document lacks genuine security assessment identity, target scope, testing methodology, and assessment findings.",
        extracted_text=clean_text,
        extraction_method=extraction_method,
        ocr_attempted=ocr_attempted,
        ocr_succeeded=ocr_succeeded,
        assessment_indicators=indicators,
    )


def validate_and_classify_vapt_file(file_path: str, filename: str) -> DocumentValidationResult:
    """
    Full Stage 1-4 validation pipeline for uploaded VAPT report files:
    Integrity -> Extraction / OCR -> Contextual Classification.
    """
    integrity_ok, err_status, err_msg, fail_stage = _validate_file_integrity(file_path, filename)
    if not integrity_ok:
        stages = build_vapt_pipeline_stages(
            uploaded=True,
            integrity_ok=(fail_stage != "integrity"),
            integrity_detail=err_msg if fail_stage == "integrity" else "File format and signature verified",
            extraction_ok=False,
            extraction_detail=err_msg if fail_stage == "extraction" else "",
            classification_ok=False,
            classification_detail=err_msg if fail_stage == "classification" else "",
            failed_at=fail_stage,
        )
        return DocumentValidationResult(
            classification_status=err_status,
            is_valid_vapt_report=False,
            is_source_code=(err_status == VALID_SOURCE_CODE),
            message=err_msg,
            reason=err_msg,
            pipeline_stages=stages,
        )

    extracted_text, method, ocr_attempted, ocr_succeeded = extract_document_text(file_path, filename)
    result = classify_vapt_document(
        extracted_text,
        filename=filename,
        extraction_method=method,
        ocr_attempted=ocr_attempted,
        ocr_succeeded=ocr_succeeded,
    )

    if not result.is_valid_vapt_report:
        fail_stage = (
            "extraction"
            if result.classification_status == UNREADABLE_DOCUMENT
            else ("evidence_validation" if result.classification_status == INSUFFICIENT_SECURITY_EVIDENCE else "classification")
        )
        result.pipeline_stages = build_vapt_pipeline_stages(
            uploaded=True,
            integrity_ok=True,
            integrity_detail="File signature and integrity verified",
            extraction_ok=(fail_stage != "extraction"),
            extraction_detail=(
                result.message
                if fail_stage == "extraction"
                else f"Extracted text via {method}" + (" (OCR used)" if ocr_succeeded else "")
            ),
            classification_ok=(fail_stage == "evidence_validation"),
            classification_detail=result.message if fail_stage == "classification" else "Security report identity checked",
            evidence_ok=False,
            evidence_detail=result.message if fail_stage == "evidence_validation" else "",
            failed_at=fail_stage,
        )
    else:
        result.pipeline_stages = build_vapt_pipeline_stages(
            uploaded=True,
            integrity_ok=True,
            integrity_detail="File signature and integrity verified",
            extraction_ok=True,
            extraction_detail=f"Extracted readable content via {method}" + (" (OCR)" if ocr_succeeded else ""),
            classification_ok=True,
            classification_detail=f"Classified as {VALID_VAPT_REPORT}",
            evidence_ok=True,
            evidence_detail="Assessment scope, testing context, and observation structure verified",
        )
    return result
