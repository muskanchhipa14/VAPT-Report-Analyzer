# System Design Document (SDD)
## Intelligent VAPT Report Analyzer & AI Remediation Engine
### Automated Vulnerability Assessment Ingestion, Multi-Language Static Code Analysis (SAST), Cross-Source Correlation & Framework-Aware Remediation

---

## Academic Project Attribution & Document Control

### Banasthali Vidyapith
**Department of Computer Science and Engineering**  
**Program:** Bachelor of Technology (B.Tech.) in Computer Science and Engineering  
**Academic Session:** 2026–2027  
**Project Group:** GROUP VII

| Group Member Name | Roll / Student ID | Degree Program | Department |
| :--- | :--- | :--- | :--- |
| **Muskan Chhipa** | `2316474` | B.Tech. Computer Science and Engineering | Department of CSE, Banasthali Vidyapith |
| **Nandini Sharma** | `2316480` | B.Tech. Computer Science and Engineering | Department of CSE, Banasthali Vidyapith |
| **Priya Agarwal** | `2316510` | B.Tech. Computer Science and Engineering | Department of CSE, Banasthali Vidyapith |

---

## Technical Document Metadata

| Attribute | Specification |
| :--- | :--- |
| **System Name** | Intelligent VAPT Report Analyzer & AI Remediation Engine |
| **Document Version** | 1.0.0 (Capstone Architectural Baseline) |
| **Project Group** | GROUP VII — B.Tech. CSE (Banasthali Vidyapith) |
| **Target Audience** | Academic Evaluators, Security Architects, DevSecOps Engineers, C-DAC Officers |
| **Classification** | Academic Capstone Specification / C-DAC Guidelines Compliant |
| **Applicable Standards** | C-DAC Security Guidelines, OWASP Top 10 (2021), MITRE CWE, ISO/IEC 27001 |

---

## Table of Contents

1. [Executive Summary & Problem Statement](#1-executive-summary--problem-statement)
2. [Architectural Principles & Design Goals](#2-architectural-principles--design-goals)
3. [System Architecture & C4 Models](#3-system-architecture--c4-models)
   - [3.1 Level 1: System Context](#31-level-1-system-context)
   - [3.2 Level 2: Container Architecture](#32-level-2-container-architecture)
   - [3.3 Level 3: Component Decomposition](#33-level-3-component-decomposition)
4. [Core Subsystems & Workflow Specifications](#4-core-subsystems--workflow-specifications)
   - [4.1 Subsystem 1: Multi-Format VAPT Ingestion Engine (Flow 1)](#41-subsystem-1-multi-format-vapt-ingestion-engine-flow-1)
   - [4.2 Subsystem 2: Multi-Language Static Application Security Testing (SAST) Engine (Flow 2)](#42-subsystem-2-multi-language-static-application-security-testing-sast-engine-flow-2)
   - [4.3 Subsystem 3: Cross-Source Correlation & Ground-Truth Verification Engine (Flow 3)](#43-subsystem-3-cross-source-correlation--ground-truth-verification-engine-flow-3)
   - [4.4 Subsystem 4: Dual-Layer AI Remediation & Synthesis Engine](#44-subsystem-4-dual-layer-ai-remediation--synthesis-engine)
   - [4.5 Subsystem 5: Security Knowledge Base & CWE Taxonomy](#45-subsystem-5-security-knowledge-base--cwe-taxonomy)
   - [4.6 Subsystem 6: Executive PDF Reporting Engine](#46-subsystem-6-executive-pdf-reporting-engine)
5. [Data Architecture & Entity-Relationship Model](#5-data-architecture--entity-relationship-model)
   - [5.1 Database Entity Relationship Diagram (ERD)](#51-database-entity-relationship-diagram-erd)
   - [5.2 Data Dictionary & Schema Definitions](#52-data-dictionary--schema-definitions)
   - [5.3 Dynamic Schema Verification Mechanics](#53-dynamic-schema-verification-mechanics)
6. [Security Architecture & Governance](#6-security-architecture--governance)
   - [6.1 Authentication & Session Life Cycle](#61-authentication--session-life-cycle)
   - [6.2 C-DAC Role-Based Access Control (RBAC) Hierarchy](#62-c-dac-role-based-access-control-rbac-hierarchy)
   - [6.3 Sandboxing, Input Validation & Exploit Mitigations](#63-sandboxing-input-validation--exploit-mitigations)
   - [6.4 Security Audit Logging & Compliance Ledger](#64-security-audit-logging--compliance-ledger)
7. [API Interface Specifications](#7-api-interface-specifications)
8. [Frontend Client Architecture](#8-frontend-client-architecture)
9. [Deployment, Infrastructure & Operational Resilience](#9-deployment-infrastructure--operational-resilience)
10. [Traceability Matrix & Test Strategy](#10-traceability-matrix--test-strategy)

---

## 1. Executive Summary & Problem Statement

### 1.1 Context
In contemporary software development lifecycles (SDLC) and security assurance practices, vulnerability assessments and penetration testing (VAPT) are regularly conducted. However, the operational handoff between penetration testers and software engineering teams suffers from critical friction points:

1. **Unstructured & Disjointed Reporting**: VAPT findings are delivered in heterogeneous, human-oriented formats (`.pdf`, `.docx`, scans, screenshot artifacts) containing unstructured text, inconsistent vulnerability descriptions, and variable CWE references.
2. **High False Positive Burden & Manual Triaging**: Triage requires security analysts to manually inspect codebases to verify whether an identified finding actually exists in source code or is a scanner artifact.
3. **Generic & Impractical Remediation Advice**: Standard pentest reports deliver generic advice (e.g., *"Validate all inputs"*, *"Use parameterization"*) without context-aware syntax or framework-specific replacement code.
4. **Air-Gapped & High-Security Compliance (C-DAC)**: National institutions and sovereign organizations (such as C-DAC) require strict Role-Based Access Control (RBAC), code confidentiality, complete auditability, and the ability to operate securely in air-gapped or hybrid environments without leaking intellectual property to public clouds.

### 1.2 System Solution
The **VAPT Report Analyzer & SAST Security Platform** is an enterprise-grade, dual-mode cybersecurity system designed to automate vulnerability assessment ingestion, static syntax code analysis (SAST), cross-source correlation, and language-specific remediation generation.

The platform provides three primary operational workflows:
* **Flow 1 (Report Analysis)**: Ingests unstructured reports (`.pdf`, `.docx`, `.txt`, images), extracts findings via heuristic keyword and CWE matching, maps issues to the Knowledge Base, and synthesizes actionable remediations.
* **Flow 2 (SAST Code Scanner)**: Ingests source code archives (`.zip`) or individual source files, safely extracts them with anti-ZipSlip and quota protections, detects languages/frameworks, performs Abstract Syntax Tree (AST) and structural rule inspection, pinpoints exact vulnerable lines, and provides secure drop-in code fixes.
* **Flow 3 (Combined Correlation Engine)**: Cross-references VAPT report claims against ground-truth source code AST findings to verify flaws (`CONFIRMED` vs `NOT CONFIRMED IN CODE` vs `ADDITIONAL SOURCE FINDING`), eliminating false positives and generating verified replacement code.

---

## 2. Architectural Principles & Design Goals

| Principle | Architectural Decision | Rationale |
| :--- | :--- | :--- |
| **Strict Static Evaluation** | No execution, loading, or compilation of untrusted code | Prevents remote code execution (RCE) during SAST processing of malicious or untrusted repositories. |
| **Defense in Depth** | Multi-tier input validation, Zip Slip guards, decompression quotas | Guarantees protection against archive traversal attacks, disk exhaustion, and denial of service. |
| **Offline Resilience (Air-Gap Ready)** | Dual-layer AI remediation (Live LLM with offline Semantic Fallback) | Ensures 100% operational availability and consistent deterministic fixes even when internet connectivity is severed. |
| **Zero-Trust Role-Based Access** | C-DAC RBAC hierarchy with explicit clearance for source code assets | Restricts confidential proprietary codebases to cleared Security Officers and Analysts; denies access to standard users with immutable audit logging. |
| **Deterministic Rule AST Verification** | AST NodeVisitor and concrete structural pattern matchers | Eliminates nondeterminism and hallucination in syntactic flaw detection while maintaining sub-second scanning performance. |

---

## 3. System Architecture & C4 Models

### 3.1 Level 1: System Context

```mermaid
flowchart TD
    subgraph Users ["Actors & External Stakeholders"]
        CDACOfficer["C-DAC Security Officer\n(Full Clearance, Source Access)"]
        SecAnalyst["Security Analyst\n(Scanning & Audit Clearance)"]
        StdUser["Standard User\n(Reports & Knowledge Base Only)"]
    end

    subgraph Platform ["VAPT Report Analyzer & SAST Platform"]
        VAPTSystem["VAPT Analyzer & Remediation Engine\n(FastAPI + React + Static Analysis)"]
    end

    subgraph External ["External Services (Optional / Configurable)"]
        GeminiAPI["Google Gemini 1.5 Flash"]
        GroqAPI["Groq LLaMA-3.3-70B"]
        OpenAIAPI["OpenAI GPT-4o-mini"]
    end

    CDACOfficer -->|"Manage audits, scan source code, download reports"| VAPTSystem
    SecAnalyst -->|"Upload reports, run SAST & combined scans"| VAPTSystem
    StdUser -->|"Upload VAPT reports, view general findings"| VAPTSystem

    VAPTSystem -.->|"Optional Live AI Remediation (when keys present)"| GeminiAPI
    VAPTSystem -.->|"Optional Live AI Remediation"| GroqAPI
    VAPTSystem -.->|"Optional Live AI Remediation"| OpenAIAPI
```

---

### 3.2 Level 2: Container Architecture

The system is decomposed into four decoupled containers: Frontend SPA, Backend REST API, Persistence Layer, and the Executive PDF Engine.

```mermaid
flowchart LR
    subgraph Client ["Client Presentation Tier"]
        SPA["React 18 Single Page Application\n(Tailwind CSS, Lucide Icons, Recharts)\nPort: 3000"]
    end

    subgraph Application ["Application Services Tier"]
        FastAPIApp["FastAPI REST Application\n(Python 3.10+, Uvicorn)\nPort: 8000"]
        AuthMiddleware["OAuth2 & C-DAC RBAC Guard"]
        ParserEngine["Multi-Format Parser Engine\n(PyMuPDF, python-docx, pytesseract)"]
        SASTEngine["Static AST & Structural Scanner\n(Python AST, Structural Rules)"]
        CorrelationEngine["Cross-Source Correlation Engine"]
        RemediationEngine["Dual-Layer AI Remediation Engine\n(Live LLMs + Semantic Synthesizer)"]
        ReportLabEngine["Executive PDF Generator\n(ReportLab Custom NumberedCanvas)"]
    end

    subgraph Data ["Data & Storage Tier"]
        SQLiteDB[("Relational Database\nSQLite (Default) / PostgreSQL")]
        TempStorage[("Isolated Temporary Sandbox\n(OS Temp / Auto-cleanup)")]
    end

    SPA -->|"HTTPS / JSON REST API (JWT HS256)"| FastAPIApp
    FastAPIApp --> AuthMiddleware
    AuthMiddleware --> ParserEngine
    AuthMiddleware --> SASTEngine
    AuthMiddleware --> CorrelationEngine
    CorrelationEngine --> RemediationEngine
    SASTEngine --> RemediationEngine
    ParserEngine --> RemediationEngine
    RemediationEngine --> ReportLabEngine

    FastAPIApp -->|"SQLAlchemy 2.0 ORM"| SQLiteDB
    ParserEngine & SASTEngine -->|"Temporary Safe Unpack"| TempStorage
```

---

### 3.3 Level 3: Component Decomposition

```mermaid
graph TD
    subgraph API_Routers ["API Routing Tier"]
        R_Auth["/auth (JWT Auth & Lifecycle)"]
        R_Reports["/reports (VAPT Report Management)"]
        R_Source["/source-code (SAST Archives & Scans)"]
        R_Analysis["/api (Analysis, Combined, Remediation)"]
        R_Vuln["/vulnerabilities (Finding Lifecycle)"]
        R_KB["/knowledge-base (CWE Catalog)"]
        R_Logs["/logs (Compliance Audit Trail)"]
    end

    subgraph Core_Services ["Processing & Business Services Tier"]
        S_SafeZip["Safe Extraction & Quota Guard\n(Anti-ZipSlip, File Limits)"]
        S_LangDetect["Language & Framework Detector\n(Extension, Syntax, Imports)"]
        S_ASTScan["AST & Structural Analyzers\n(Python, JS/TS, Java, C/C++, PHP, Go, C#)"]
        S_Correlate["Correlation & Matching Service\n(Report vs SAST Verification)"]
        S_Remediate["AI Remediation Service\n(Prompt Builder, Live LLM, Semantic Engine)"]
        S_KB["Knowledge Base Service\n(39+ CWEs, OWASP 2021)"]
        S_Audit["Audit Log Service & Helper"]
        S_PDF["ReportLab PDF Generator"]
    end

    R_Analysis --> S_SafeZip
    R_Source --> S_SafeZip
    S_SafeZip --> S_LangDetect
    S_LangDetect --> S_ASTScan
    R_Analysis --> S_Correlate
    S_ASTScan --> S_Remediate
    S_Correlate --> S_Remediate
    S_Remediate --> S_KB
    R_Analysis --> S_Audit
    R_Reports --> S_PDF
    R_Source --> S_PDF
```

---

## 4. Core Subsystems & Workflow Specifications

### 4.1 Subsystem 1: Multi-Format VAPT Ingestion Engine (Flow 1)

The Ingestion Engine accepts penetration testing reports across multiple enterprise formats, extracts raw text and structural tables, and isolates vulnerability findings.

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as Security Analyst
    participant API as /api/analyze/report
    participant Temp as Temp Sandbox
    participant Parser as Multi-Format Parser
    participant KB as Knowledge Base
    participant Remediation as AI Remediation Engine
    participant DB as Relational Store

    Analyst->>API: Upload VAPT Report (.pdf, .docx, image, .txt)
    API->>Temp: Stream to isolated unique temp file
    alt PDF Document
        API->>Parser: parse_vapt_pdf() via pypdf / PyMuPDF
    else Word Document (.docx)
        API->>Parser: parse_vapt_docx() via python-docx
    else Scan / Screenshot (.png, .jpg, etc.)
        API->>Parser: parse_vapt_image() via pytesseract OCR
    else Plain Text (.txt)
        API->>Parser: parse_vapt_text()
    end

    Parser->>Parser: Extract CWE patterns (e.g. CWE-89) & Heuristic Keywords
    Parser->>Parser: Proximity search for referenced filenames & line numbers
    Parser->>KB: Retrieve vulnerability context & baseline mitigation
    Parser->>Remediation: generate_remediation() for detected context
    Remediation-->>Parser: Synthesized 'why_vulnerable', fix & secure code
    Parser->>DB: Persist Report & Vulnerability entities
    API->>Temp: Secure deletion of temp file in finally block
    API-->>Analyst: Return structured findings with AI remediation
```

#### Parsing & Extraction Mechanics:
1. **CWE Pattern Priority**: The parser executes strict regular expressions matching canonical CWE markers (e.g., `\bCWE-\d+\b`). If detected, CWE matching takes precedence over heuristic keyword searching.
2. **Keyword Heuristic Fallback**: Evaluates secondary regex patterns (e.g., `sql\s*injection`, `cross-site\s*scripting`, `remote\s*code\s*execution`).
3. **Proximity Window Clustering**: Identifies file references and line numbers closest in character distance ($\Delta \le 400$ characters) to the identified finding keyword, establishing location metadata.

---

### 4.2 Subsystem 2: Multi-Language Static Application Security Testing (SAST) Engine (Flow 2)

The SAST Engine performs static parsing across multi-language source archives or individual files without runtime execution.

```mermaid
flowchart TD
    Upload[User Uploads .zip Archive or Code File] --> Validate{Validate Archive Quotas}
    Validate -->|Exceeds Limits| Reject[HTTP 400 Rejection]
    Validate -->|Valid| Extract[safe_extract_zip with Canonical Path Check]
    
    Extract --> ScanTree[Directory Walker]
    ScanTree --> FilterPath{Filter Ignored Dirs & Binaries}
    FilterPath -->|node_modules, .git, venv, .exe, .class| SkipFile[Skip Entry]
    FilterPath -->|Source Code File| DetectContext[Detect Language, Framework, DB Driver]
    
    DetectContext --> LangRouter{Language Router}
    LangRouter -->|Python| PyAST[Python AST NodeVisitor + Regex]
    LangRouter -->|JavaScript / TypeScript| JSAST[Structural Pattern & JSX Regex]
    LangRouter -->|Java| JavaRules[Java Pattern & API Inspector]
    LangRouter -->|C / C++| CRules[C/C++ Unsafe Memory Inspector]
    LangRouter -->|PHP| PHPRules[PHP Sink & RCE Analyzer]
    LangRouter -->|C# (.NET)| CSharpRules[C# Deserialization & Query Analyzer]
    LangRouter -->|Go| GoRules[Go Concurrency & Command Analyzer]
    
    PyAST & JSAST & JavaRules & CRules & PHPRules & CSharpRules & GoRules --> Aggregate[Aggregate ScanFinding Objects]
    Aggregate --> EnrichKB[Enrich with Knowledge Base & OWASP Top 10]
    EnrichKB --> SynthRem[Synthesize Remediation & Secure Code]
    SynthRem --> PersistDB[(Save Analysis & Findings in DB)]
    PersistDB --> Cleanup[Clean Temporary Directory in finally block]
```

#### Language Rule Coverage Matrix:

| Language | Primary Detection Method | Key Vulnerabilities Detected & CWE Mappings |
| :--- | :--- | :--- |
| **Python** | `ast.parse()` + `NodeVisitor` | CWE-89 (SQLi string concat/formatting), CWE-78 (Command injection via `os.system`, `subprocess` shell=True), CWE-502 (Insecure `pickle`/`yaml.load`), CWE-327 (MD5/SHA1), CWE-798 (Secrets/entropy), CWE-22 (Path traversal), CWE-918 (SSRF in `requests`), CWE-330 (Insecure PRNG), CWE-489 (Active Debug mode). |
| **JavaScript / TypeScript** | Structural Regex & JSX AST Pattern Matching | CWE-79 (XSS via `innerHTML`, `outerHTML`, React `dangerouslySetInnerHTML`), CWE-78 (`child_process.exec`), CWE-89 (`db.query` concatenation), CWE-1321 (Prototype Pollution), CWE-22 (`fs.readFile` traversal), CWE-918 (SSRF in `axios`/`fetch`), CWE-327 (Crypto MD5), CWE-798 (Hardcoded tokens). |
| **Java** | Structural Pattern & Method Invocation Matching | CWE-89 (Dynamic `Statement.executeQuery`), CWE-78 (`Runtime.getRuntime().exec`, `ProcessBuilder`), CWE-611 (XXE in unhardened `DocumentBuilderFactory`), CWE-22 (Unsafe `new File()`), CWE-502 (`ObjectInputStream.readObject`), CWE-327 (`MessageDigest` MD5/SHA-1), CWE-798 (Hardcoded passwords). |
| **C / C++** | Pattern & Unsafe Buffer Scanner | CWE-120 (Buffer Overflow in `strcpy`, `strcat`, `gets`, `sprintf`), CWE-134 (Format String vulnerabilities), CWE-78 (`system()`, `popen()`), CWE-327 (Weak hashing algorithms). |
| **PHP** | Structural Syntax & Sink Inspector | CWE-89 (`mysqli_query`, `mysql_query`), CWE-94 / CWE-78 (`eval()`, `system()`, `exec()`, `passthru()`), CWE-98 (File inclusion `include($_GET)`), CWE-79 (Unsanitized `echo $_GET`). |
| **C# (.NET)** | Structural Call & Pattern Analyzer | CWE-89 (Unparameterized `SqlCommand.CommandText`), CWE-502 (Insecure `BinaryFormatter.Deserialize`), CWE-78 (`Process.Start`), CWE-22 (File stream path traversal). |
| **Go** | AST / Pattern Inspection | CWE-89 (String formatting in `db.Query`), CWE-78 (`exec.Command` with user string concatenation), CWE-327 (Weak crypto / MD5). |

---

### 4.3 Subsystem 3: Cross-Source Correlation & Ground-Truth Verification Engine (Flow 3)

The Correlation Engine bridges the gap between third-party pentest findings and real source code repositories, determining whether an external report finding represents a real vulnerability or a false positive.

```mermaid
flowchart TD
    ReportFinding[Report Finding CWE-X in File Y] --> LookupSource{Does File Y exist in Source Archive?}
    LookupSource -->|No| Unverified["UNVERIFIED (FILE NOT INCLUDED)\nConfidence: Low\nSource file not provided in archive"]
    LookupSource -->|Yes| RunSAST{Did SAST Engine detect CWE-X in File Y?}
    RunSAST -->|Yes| Confirmed["CONFIRMED\nConfidence: High (Verified against Code)\nExact line & code verified"]
    RunSAST -->|No| NotConfirmed["NOT CONFIRMED IN CODE\nConfidence: Medium (Inspected, No Flaw)\nPotential False Positive / Mitigated Flaw"]
    
    SASTUnmatched[SAST detects Flaw Z not in Report] --> ExtraFinding["ADDITIONAL SOURCE FINDING\nConfidence: High (Direct Code SAST Detection)\nOmission in external VAPT report"]

    Confirmed --> RemediateAll[Synthesize Context-Aware AI Remediations for All Findings]
    NotConfirmed --> RemediateAll
    Unverified --> RemediateAll
    ExtraFinding --> RemediateAll
```

#### Correlation Verification Matrix:
* **CONFIRMED**: Report finding matches SAST AST detection on the same CWE and filename. Confirms the issue is an active vulnerability.
* **NOT CONFIRMED IN CODE**: Target file was uploaded and parsed by SAST, but automated security checks found no vulnerable syntax. Flagged as a likely false positive or remediated item.
* **UNVERIFIED (FILE NOT INCLUDED)**: The report cited a file that does not exist in the source upload.
* **ADDITIONAL SOURCE FINDING**: SAST discovered a severe code-level vulnerability that the penetration testing team missed.

---

### 4.4 Subsystem 4: Dual-Layer AI Remediation & Synthesis Engine

To provide reliable, production-ready remediation code without hallucination, the AI Remediation Service utilizes a resilient dual-layer architecture.

```mermaid
flowchart TD
    InputContext[Vulnerability Context: CWE, Language, Framework, Code, Line] --> KeyCheck{External API Key Configured?\nGEMINI_API_KEY / GROQ_API_KEY / OPENAI_API_KEY}
    
    KeyCheck -->|Yes| TryLive[Call External LLM with Structured JSON Schema & AI_SYSTEM_PROMPT]
    TryLive --> LiveSuccess{Valid JSON Response Received?}
    LiveSuccess -->|Yes| ReturnLive[Return High-Precision LLM Output]
    LiveSuccess -->|Timeout / Rate-Limit / Parse Error| FallbackOffline[Fallback to Deterministic Semantic Engine]
    
    KeyCheck -->|No (Air-gapped / Offline)| FallbackOffline
    
    FallbackOffline --> LangCheck{Is Programming Language Known?}
    LangCheck -->|No / Unknown| SafeUnknown[Return Guarded Response:\nExplicitly states language is unknown\nRefuses to invent synthetic code]
    LangCheck -->|Yes| SemanticSynthesis[Generate Language-Specific Parameterized Code,\n'why_vulnerable', Implementation & Verification Steps]
    
    SafeUnknown --> StandardPayload[Return Structured Remediation Payload]
    SemanticSynthesis --> StandardPayload
    ReturnLive --> StandardPayload
```

#### Centralized Remediation Payload Schema:
```json
{
  "vulnerability": "SQL Injection",
  "cwe_id": "CWE-89",
  "severity": "High",
  "language": "Python",
  "framework": "SQLAlchemy ORM",
  "file": "models/user_dao.py",
  "line": 42,
  "description": "Improper neutralization of special elements used in a SQL Command.",
  "why_vulnerable": "The application dynamically concatenates user input into the query string without binding parameters, permitting SQL syntax injection.",
  "knowledge_base_remediation": "Utilize parameterized queries or ORM query abstractions.",
  "ai_remediation": "Refactor raw SQL execution to use SQLAlchemy query filtering or text(:param) bound parameters.",
  "secure_code": "user = db.query(User).filter(User.id == user_id).first()",
  "implementation_steps": [
    "Locate dynamic SQL concatenation in user_dao.py:42.",
    "Refactor query to use model-based filter() or parameterized text() syntax.",
    "Ensure input variables are passed as bound parameters, not string interpolations."
  ],
  "verification_steps": [
    "Execute unit test passing \"1 OR 1=1\" as parameter; confirm single record return.",
    "Inspect database query log to verify parameterized statement execution."
  ]
}
```

---

### 4.5 Subsystem 5: Security Knowledge Base & CWE Taxonomy

The Knowledge Base is pre-seeded with 39+ canonical CWE vulnerabilities mapped to the OWASP Top 10 (2021) and MITRE CAPEC attack patterns.

```text
Knowledge Base Taxonomy
├── A01:2021 - Broken Access Control
│   ├── CWE-22: Path Traversal
│   ├── CWE-639: Insecure Direct Object Reference (IDOR)
│   └── CWE-862: Missing Authorization
├── A02:2021 - Cryptographic Failures
│   ├── CWE-327: Use of a Broken or Risky Cryptographic Algorithm
│   ├── CWE-798: Use of Hard-coded Credentials
│   └── CWE-330: Use of Insufficiently Random Values
├── A03:2021 - Injection
│   ├── CWE-89: SQL Injection
│   ├── CWE-78: OS Command Injection
│   ├── CWE-79: Cross-Site Scripting (XSS)
│   └── CWE-611: Improper Restriction of XML External Entity Reference (XXE)
├── A05:2021 - Security Misconfiguration
│   ├── CWE-489: Active Debug Code in Production
│   └── CWE-693: Missing Security Headers
└── A08:2021 - Software and Data Integrity Failures
    ├── CWE-502: Deserialization of Untrusted Data
    └── CWE-1321: Prototype Pollution
```

---

### 4.6 Subsystem 6: Executive PDF Reporting Engine

The PDF generation engine leverages **ReportLab** with a custom two-pass canvas (`NumberedCanvas`) that computes exact page counts and attaches dynamic security headers and confidentiality footers.

```mermaid
flowchart TD
    Init[Initialize SimpleDocTemplate] --> CoverPage[Draw Executive Cover Page\nSuppress Running Header/Footer]
    CoverPage --> PageBreak1[PageBreak]
    PageBreak1 --> ExecSummary[Render Executive Summary & Severity KPI Table]
    ExecSummary --> ChartTable[Render Risk Distribution & Compliance Matrix]
    ChartTable --> FindingsLoop[Iterate Findings]
    FindingsLoop --> FindingCard[Render Finding Box:\n- CWE, Severity, Status\n- File Name & Line\n- Why Vulnerable\n- Vulnerable Code Box\n- Secure Replacement Code Box\n- Verification Checklist]
    FindingCard --> NextFinding{More Findings?}
    NextFinding -->|Yes| FindingsLoop
    NextFinding -->|No| TwoPass[Two-Pass NumberedCanvas:\nCalculate 'Page X of Y'\nStamp C-DAC Confidentiality Banner]
    TwoPass --> StreamPDF[Stream BytesIO buffer to client as application/pdf]
```

---

## 5. Data Architecture & Entity-Relationship Model

### 5.1 Database Entity Relationship Diagram (ERD)

```mermaid
erDiagram
    USERS ||--o{ REPORTS : uploads
    USERS ||--o{ SOURCE_CODE_ANALYSES : conducts
    USERS ||--o{ AUDIT_LOGS : triggers
    
    REPORTS ||--o{ VULNERABILITIES : contains
    SOURCE_CODE_ANALYSES ||--o{ SOURCE_CODE_FINDINGS : produces
    
    KNOWLEDGE_BASE ||--o{ VULNERABILITIES : enriches
    KNOWLEDGE_BASE ||--o{ SOURCE_CODE_FINDINGS : enriches

    USERS {
        int id PK
        string name
        string email UK
        string password
        string role "cdac_officer | security_analyst | user"
    }

    REPORTS {
        int id PK
        string filename
        string status "Uploaded | Completed | Failed"
        int vulnerabilities_count
        int user_id FK
    }

    VULNERABILITIES {
        int id PK
        string report_name
        string vulnerability_name
        string severity "Critical | High | Medium | Low"
        string cwe_id
        string file_name
        int line_number
        string status "Open | Resolved"
        string cve_id
        string language
        string framework
        text evidence
        text why_vulnerable
        text ai_remediation
        text secure_code
        text implementation_steps
        text verification_steps
    }

    SOURCE_CODE_ANALYSES {
        int id PK
        string project_name
        string filename
        string status
        int files_scanned
        int lines_scanned
        int vulnerabilities_count
        int critical_count
        int high_count
        int medium_count
        int low_count
        int user_id FK
        datetime created_at
    }

    SOURCE_CODE_FINDINGS {
        int id PK
        int analysis_id FK
        string file_name
        int line_number
        string language
        string vulnerability_name
        string cwe_id
        string severity
        string confidence
        text matched_code
        text code_snippet
        text suggested_fix
        text description
        text remediation
        text recommendation
        string owasp_category
        string framework
        text why_vulnerable
        text ai_remediation
        text secure_code
        text implementation_steps
        text verification_steps
        datetime created_at
    }

    KNOWLEDGE_BASE {
        int id PK
        string cwe_id UK
        string vulnerability_name
        string severity
        string owasp_category
        string capec_id
        text description
        text recommendations
        text remediation
    }

    AUDIT_LOGS {
        int id PK
        string user_name
        string action
        string module
        string status "Success | Failed | Denied"
        datetime timestamp
    }
```

---

### 5.2 Data Dictionary & Schema Definitions

#### 1. Table: `users`
* `id` (INTEGER, Primary Key, Auto-increment)
* `name` (VARCHAR, Non-null): Display name.
* `email` (VARCHAR, Unique, Indexed, Non-null): Authentication credential.
* `password` (VARCHAR, Non-null): Bcrypt hashed password.
* `role` (VARCHAR, Default 'user'): Normalized role (`cdac_officer`, `security_analyst`, `user`).

#### 2. Table: `reports`
* `id` (INTEGER, Primary Key)
* `filename` (VARCHAR, Non-null): Ingested report document name.
* `status` (VARCHAR, Default 'Uploaded'): Processing lifecycle status.
* `vulnerabilities_count` (INTEGER, Default 0): Aggregate finding count.
* `user_id` (INTEGER, Indexed, Nullable): Foreign key referencing `users.id`.

#### 3. Table: `vulnerabilities`
* `id` (INTEGER, Primary Key)
* `report_name` (VARCHAR, Non-null): References originating report.
* `vulnerability_name` (VARCHAR, Non-null): Identified flaw taxonomy.
* `severity` (VARCHAR, Non-null): 'Critical', 'High', 'Medium', 'Low', 'Info'.
* `cwe_id` (VARCHAR, Non-null): Standardized Common Weakness Enumeration ID.
* `file_name` (VARCHAR, Nullable): Identified file reference.
* `line_number` (INTEGER, Nullable): Line number of flaw.
* `status` (VARCHAR, Default 'Open'): Remediation state ('Open', 'Resolved').
* `why_vulnerable`, `ai_remediation`, `secure_code`, `implementation_steps`, `verification_steps` (TEXT): AI synthesis fields.

#### 4. Table: `source_code_analyses`
* `id` (INTEGER, Primary Key)
* `project_name` (VARCHAR, Non-null): Name of inspected archive or snippet.
* `filename` (VARCHAR, Non-null): Original file name.
* `status` (VARCHAR): Status ('Completed', 'Failed').
* `files_scanned`, `lines_scanned`, `vulnerabilities_count` (INTEGER): Metrics.
* `critical_count`, `high_count`, `medium_count`, `low_count` (INTEGER): Severity metrics.
* `user_id` (INTEGER, Indexed): Uploader ID.
* `created_at` (DATETIME): Timestamp.

#### 5. Table: `source_code_findings`
* `id` (INTEGER, Primary Key)
* `analysis_id` (INTEGER, Foreign Key with cascade delete)
* `file_name`, `line_number`, `language` (VARCHAR, INTEGER, VARCHAR)
* `vulnerability_name`, `cwe_id`, `severity`, `confidence` (VARCHAR)
* `matched_code`, `code_snippet`, `suggested_fix` (TEXT)
* `why_vulnerable`, `ai_remediation`, `secure_code` (TEXT)
* `implementation_steps`, `verification_steps` (TEXT JSON array)

#### 6. Table: `knowledge_base`
* `id` (INTEGER, Primary Key)
* `cwe_id` (VARCHAR, Unique, Indexed)
* `vulnerability_name`, `severity`, `owasp_category`, `capec_id` (VARCHAR)
* `description`, `recommendations`, `remediation` (TEXT)

#### 7. Table: `audit_logs`
* `id` (INTEGER, Primary Key)
* `user_name` (VARCHAR, Non-null): Actor username.
* `action` (VARCHAR, Non-null): Executed operation.
* `module` (VARCHAR, Non-null): Target subsystem ('Auth', 'SAST Scanner', 'Access Control', 'Reports').
* `status` (VARCHAR, Non-null): 'Success', 'Failed', 'Denied'.
* `timestamp` (DATETIME): UTC event timestamp.

---

### 5.3 Dynamic Schema Verification Mechanics

To prevent deployment schema breakages on existing databases without full migration overhead, the platform implements runtime schema inspection (`_ensure_sqlite_columns()` in `main.py`). Upon server startup, PRAGMA metadata is read and missing columns are safely patched via `ALTER TABLE ADD COLUMN`.

---

## 6. Security Architecture & Governance

### 6.1 Authentication & Session Life Cycle

* **Algorithm**: JSON Web Tokens (JWT) signed with HMAC-SHA256 (`HS256`).
* **Token Expiration**: Configurable (`ACCESS_TOKEN_EXPIRE_MINUTES`, default 1440 minutes / 24 hours).
* **Password Hashing**: Passlib Bcrypt salt-and-hash with legacy compatibility checking.
* **Client Handshake**: Axios request interceptor injects `Authorization: Bearer <token>`; response interceptor purges expired sessions on `401 Unauthorized` and returns user to `/login`.

---

### 6.2 C-DAC Role-Based Access Control (RBAC) Hierarchy

The platform implements a security clearance model conforming to C-DAC confidentiality directives for proprietary code assets:

```text
C-DAC RBAC Permission Matrix
├── ROLE_CDAC_OFFICER (Full Clearance)
│   ├── Upload & Parse VAPT Reports
│   ├── View & Search Knowledge Base
│   ├── Perform SAST & Combined Correlation Scans
│   ├── View, Inspect & Download Confidential Source Code
│   ├── View Compliance Audit Logs
│   └── User Administration
├── ROLE_SECURITY_ANALYST (Audit & Analysis Clearance)
│   ├── Upload & Parse VAPT Reports
│   ├── View & Search Knowledge Base
│   ├── Perform SAST & Combined Correlation Scans
│   ├── View Source Code Snippets & AI Fixes
│   └── View Audit Logs
└── ROLE_USER (Restricted Clearance)
    ├── Upload & Parse VAPT Reports
    ├── View General Vulnerabilities & Remediation
    ├── Search Knowledge Base
    └── [RESTRICTED] Source Code Scanning & Code Inspection (403 Forbidden)
```

#### Enforcement Pattern:
Any request to `/source-code/*` or `/api/analyze/source-code` or `/api/analyze/combined` is intercepted by `require_source_code_access`. If an unauthorized role attempts access:
1. Access is denied with `HTTP 403 Forbidden`.
2. A security incident is immediately written to `audit_logs`:
   `User: <user> | Action: Unauthorized Source Code Access Attempt (<role>) | Module: Access Control | Status: Denied`.

---

### 6.3 Sandboxing, Input Validation & Exploit Mitigations

| Threat Vector | Mitigation Strategy & Implementation |
| :--- | :--- |
| **Zip Slip / Path Traversal** | Canonical absolute path validation in `safe_extract_zip()`: rejects any archive member whose resolved destination does not start with the extraction root directory or contains `..` components. |
| **Decompression Bomb (DoS)** | Hard quota limits: Max upload 50MB, max file count 2,000 files, max uncompressed size 150MB, max single file size 10MB. |
| **Remote Code Execution (RCE)** | Strictly static AST traversal and pattern inspection. Source code is never executed, compiled, evaluated with `eval()`, or imported into the Python runtime. |
| **Binary & Dependency Poisoning** | Automatic skipping of vendor and compiled paths (`node_modules`, `.git`, `venv`, `target`, `dist`) and null-byte heuristic inspection on first 1024 bytes. |
| **Data Leakage in Temp Dirs** | UUID-isolated unique temp directories guaranteed to be wiped via `cleanup_directory()` in Python `finally:` clauses. |

---

### 6.4 Security Audit Logging & Compliance Ledger

The platform maintains an immutable audit trail (`audit_logs`) recording security-relevant events across the system:
* User authentication events (Login Success, Login Failed, Password Change).
* Report upload, parsing, and deletion.
* Source code upload, static scan execution, and report downloads.
* Unauthorized access attempts (RBAC violations).

---

## 7. API Interface Specifications

### 7.1 Unified Analysis & Remediation Endpoints (`/api`)

| Method | Endpoint | Clearance | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/analyze/report` | Any Authenticated | Ingests PDF, DOCX, TXT, or Image report; parses vulnerabilities and generates AI remediations. |
| `POST` | `/api/analyze/source-code` | Officer, Analyst | Analyzes uploaded source file, ZIP archive, or pasted code string; returns SAST findings and secure fixes. |
| `POST` | `/api/analyze/combined` | Officer, Analyst | Ingests both VAPT report and source archive; executes cross-source correlation and false positive analysis. |
| `POST` | `/api/remediation/generate` | Any Authenticated | Centralized endpoint generating language- and framework-aware remediation for any structured vulnerability. |
| `GET` | `/api/vulnerabilities` | Any Authenticated | Returns all report vulnerabilities with enriched AI remediation data. |
| `GET` | `/api/vulnerabilities/{id}`| Any Authenticated | Returns single detailed vulnerability finding with AI fix. |

### 7.2 Source Code Scanner Endpoints (`/source-code`)

| Method | Endpoint | Clearance | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/source-code/analyze` | Officer, Analyst | Uploads ZIP project archive for multi-language AST scanning. |
| `GET` | `/source-code/analyses` | Officer, Analyst | Lists historical source code analyses for current user. |
| `GET` | `/source-code/analyses/{id}` | Officer, Analyst | Retrieves full analysis details including findings and snippets. |
| `DELETE` | `/source-code/analyses/{id}` | Officer, Analyst | Deletes analysis and cascades deletion to findings. |
| `GET` | `/source-code/analyses/{id}/download` | Officer, Analyst | Downloads executive SAST PDF report. |

### 7.3 Report Management Endpoints (`/reports`)

| Method | Endpoint | Clearance | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/reports/upload` | Any Authenticated | Uploads and parses VAPT report document. |
| `GET` | `/reports/` | Any Authenticated | Lists user's uploaded reports. |
| `GET` | `/reports/{id}` | Any Authenticated | Retrieves report status and finding counts. |
| `DELETE` | `/reports/{id}` | Any Authenticated | Deletes report and associated vulnerabilities. |
| `GET` | `/reports/{id}/download` | Any Authenticated | Generates and streams executive VAPT PDF report. |

### 7.4 Knowledge Base & Governance Endpoints

| Method | Endpoint | Clearance | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/knowledge-base/` | Any Authenticated | Lists all 39+ Knowledge Base CWE entries. |
| `GET` | `/knowledge-base/{cwe_id}`| Any Authenticated | Retrieves detailed definition and remediation for given CWE. |
| `GET` | `/logs/` | Officer, Analyst | Returns system security audit log trail. |
| `POST` | `/auth/login` | Public | Authenticates credentials and returns JWT bearer token. |
| `POST` | `/auth/logout` | Any Authenticated | Logs logout event and invalidates client session. |

---

## 8. Frontend Client Architecture

The frontend is constructed with React 18, React Router v6, Tailwind CSS, Lucide React icons, and Recharts.

```mermaid
graph TD
    App["App.js (Session State & Auth Route Guard)"]
    Navbar["Navbar.jsx (Role Badge & Navigation)"]
    
    subgraph Views ["Protected Views"]
        Dashboard["Dashboard.jsx\n- Report Upload Modal\n- KPI Metric Cards\n- Severity Distribution Chart\n- Report History Table"]
        SourceScanner["SourceCodeScanner.jsx\n- Multi-Tab Analysis (Archive / File / Paste / Combined)\n- Language Detection Badge\n- Code Snippet Inspector Drawer\n- PDF Export Button"]
        VulnList["VulnerabilityList.jsx\n- Severity Filter & Search\n- Status Toggle (Open/Resolved)\n- Remediation Inspector Modal"]
        KBExplorer["KnowledgeBase.jsx\n- CWE Search & Filter\n- OWASP Top 10 Mapping\n- Remediation Guidance"]
        AuditView["AuditLogs.jsx\n- Compliance Event Table\n- Status Badging (Success/Denied)\n- User & Timestamp Filter"]
    end

    App --> Navbar
    App --> Dashboard
    App --> SourceScanner
    App --> VulnList
    App --> KBExplorer
    App --> AuditView
```

### Key Client Features:
1. **Dynamic Role Badging**: Displays user clearance (`C-DAC Security Officer`, `Security Analyst`, `Standard User`) prominently in the navigation bar.
2. **Interactive Remediation Inspector Drawer**: Opens a slide-out code inspection drawer rendering syntax-highlighted vulnerable lines, root cause explanations, and copyable secure replacement code.
3. **Multi-Tab Scanner Interface**: Supports project ZIP upload, single file upload, direct code pasting, and combined VAPT + Source Code correlation mode.
4. **Resilient Error Boundaries**: Automatically displays friendly messages and handles session expiration seamlessly via Axios interceptors.

---

## 9. Deployment, Infrastructure & Operational Resilience

### 9.1 Recommended Production Deployment Topology

```mermaid
flowchart TD
    subgraph Edge ["Edge & Reverse Proxy"]
        Nginx["Nginx Reverse Proxy / TLS Termination\n(SSL/TLS, Rate Limiting, 50MB Body Limit)"]
    end

    subgraph AppServers ["Application Tier"]
        Gunicorn["Gunicorn Process Manager\n(4 Uvicorn Workers)"]
        FastAPIServer["FastAPI Application Server"]
    end

    subgraph Static ["Static Assets"]
        ReactBuild["Compiled React Static Build\n(Served via Nginx / S3)"]
    end

    subgraph Persistence ["Persistence & Storage"]
        Postgres[("PostgreSQL 15+ Enterprise DB\n(High Availability Cluster)")]
        DiskTemp[("Local SSD Temp Sandbox\n(POSIX Ephemeral)")]
    end

    Nginx -->|/api, /reports, /source-code, /auth| Gunicorn
    Nginx -->|/| ReactBuild
    Gunicorn --> FastAPIServer
    FastAPIServer --> Postgres
    FastAPIServer --> DiskTemp
```

### 9.2 Configuration Management

All runtime parameters are configured through environment variables:

| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `PROJECT_NAME` | `VAPT Report Analyzer` | Application name. |
| `DATABASE_URL` | `sqlite:///./vapt.db` | Database connection URI (SQLite or PostgreSQL). |
| `SECRET_KEY` | *(Configurable Secret)* | Cryptographic key for signing JWT tokens. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `1440` | JWT token validity lifespan (24 hours). |
| `CORS_ORIGINS` | `http://localhost:3000,http://localhost:5173` | Permitted client origin URLs. |
| `GEMINI_API_KEY` | *(Optional)* | Google Gemini generative AI API key. |
| `GROQ_API_KEY` | *(Optional)* | Groq cloud LLM API key. |
| `OPENAI_API_KEY` | *(Optional)* | OpenAI API key. |

---

## 10. Traceability Matrix & Test Strategy

### 10.1 Automated Test Suite Coverage

The platform incorporates comprehensive automated unit and integration tests located in `backend/tests/`:

1. **`test_source_scanner.py`**:
   * Validates AST rule detection for Python, JS/TS, Java, C/C++, PHP, Go, C#.
   * Tests safe code patterns to ensure zero false positives on properly parameterized queries.
   * Asserts Zip Slip directory traversal path rejection.
   * Validates decompression bomb rejection and cleanup.
   * Verifies ReportLab PDF generation stream.
2. **`test_ai_remediation.py`**:
   * Verifies that Python vulnerabilities generate Python-specific parameterized syntax (`%s` / tuple), never Java `PreparedStatement`.
   * Verifies that Java vulnerabilities generate `PreparedStatement` with bound parameters.
   * Tests unknown language handling to ensure no hallucinated code.
   * Validates combined correlation flow logic (`CONFIRMED` vs `NOT CONFIRMED IN CODE`).
3. **`test_source_code_api.py`**:
   * Verifies JWT bearer authentication on `/source-code/*` endpoints.
   * Tests C-DAC RBAC access control (verifies 403 Forbidden on standard user accounts).
   * Tests ZIP upload, findings inspection, PDF download, and analysis deletion.
4. **`test_report_upload.py`**:
   * Verifies multi-format report parsing across PDF, DOCX, TXT, and images.

---

## Conclusion & Architectural Sign-off

The **VAPT Report Analyzer & SAST Security Platform** delivers a robust, secure, and verifiable architecture addressing the real-world operational challenges of vulnerability triage. By uniting heuristic document parsing, AST static code analysis, cross-source verification, C-DAC organizational clearance, and dual-layer AI remediation synthesis, the system establishes a new benchmark for automated security engineering.
