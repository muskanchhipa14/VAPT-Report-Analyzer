# API Documentation (RESTful Interface Specification)
## Intelligent VAPT Report Analyzer & AI Remediation Engine
### Comprehensive OpenAPI / REST Endpoint Reference, RBAC Clearance Model, Request/Response Schemas & Defensive Controls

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

## Technical Interface Metadata

| Attribute | Specification |
| :--- | :--- |
| **Document Classification** | Technical API Interface Reference Specification |
| **Application Framework** | FastAPI (ASGI Framework) on Python 3.11+ / Uvicorn |
| **Authentication Scheme** | OAuth2 Bearer Token (HMAC-SHA256 JWT) |
| **Authorization Standard** | C-DAC Role-Based Access Control (RBAC Hierarchy) |
| **Serialization Formats** | Application/JSON, Multipart/Form-Data, Application/PDF |
| **Default Base URI** | `http://localhost:8000/api` and `http://localhost:8000` |
| **Interactive API Documentation** | Swagger UI (`/docs`), OpenAPI Specification (`/openapi.json`), ReDoc (`/redoc`) |

---

## 1. Architectural Overview & Security Governance

The Intelligent VAPT Report Analyzer & AI Remediation Engine exposes an enterprise-grade RESTful interface powered by FastAPI. The API architecture is organized into modular APIRouter modules enforcing decoupled micro-service boundaries, strong Pydantic request/response validation, asynchronous non-blocking I/O execution, and C-DAC compliant security governance.

### 1.1 Base Protocols & Content Negotiation
- **Transport Security:** All client-server communications are conducted over HTTP/1.1 and HTTP/2 with TLS 1.3 encryption in transit.
- **Payload Encoding:** UTF-8 encoded JSON (`application/json`) is the default format for request bodies and response payloads.
- **Binary Ingestion:** File ingestion (penetration testing PDF reports, DOCX files, source code ZIP archives) utilizes `multipart/form-data`.
- **Streaming Artifacts:** Dynamic PDF vulnerability reports and security executive summaries are delivered via `application/pdf` streaming responses (`StreamingResponse`).

### 1.2 Authentication & Session Lifecycle
Authentication is stateless and governed by cryptographic JSON Web Tokens (JWT):
1. **Login Handshake:** Clients submit credentials to `POST /auth/login`. Upon credential verification, the system issues an HMAC-SHA256 signed JWT bearer token containing the user identity, email, role, and expiration timestamp (default: 24 hours).
2. **Token Injection:** Clients attach the token to all authenticated endpoints in the HTTP Authorization header: `Authorization: Bearer <JWT_ACCESS_TOKEN>`.
3. **Session Termination:** Clients invoke `POST /auth/logout` to invalidate the active session and emit a corresponding audit log record.

### 1.3 C-DAC Role-Based Access Control (RBAC)
Endpoints enforce granular role verification according to Centre for Development of Advanced Computing (C-DAC) security clearance standards:
- **`cdac_officer` (Clearance Level 3):** Full supervisory clearance. Unrestricted access to upload and review proprietary source code archives, configure AI remediation prompts, inspect security audit trails, and administer users.
- **`security_analyst` (Clearance Level 2):** Analytical clearance. Authorized to ingest VAPT penetration reports, run AST static code analysis, execute cross-source ground-truth correlation, and generate remediation patches.
- **`user` (Clearance Level 1):** Standard institutional read-only clearance. Permitted to review sanitized vulnerability inventories and public knowledge base entries.

---

## 2. Authentication & Identity Management Endpoints

### 2.1 Authenticate User (Login)
- **Endpoint:** `POST /auth/login`
- **Access Level:** Public (No authorization header required)
- **Description:** Validates user email and password against Bcrypt-hashed credentials. Issues a signed JWT access token upon successful verification.
- **Request Body (JSON):**
```json
{
  "email": "officer@cdac.gov.in",
  "password": "SecurePass@2026"
}
```
- **Response (200 OK):**
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "bearer",
  "user": {
    "id": 1,
    "email": "officer@cdac.gov.in",
    "name": "Senior C-DAC Officer",
    "role": "cdac_officer"
  }
}
```
- **Error Responses:** `401 Unauthorized` (Invalid credentials), `422 Unprocessable Entity` (Schema validation failure).

### 2.2 Get Active Session Identity
- **Endpoint:** `GET /auth/me`
- **Access Level:** Authenticated (`cdac_officer`, `security_analyst`, `user`)
- **Description:** Returns the cryptographic identity and clearance profile of the currently authenticated token holder.

### 2.3 User Password Modification
- **Endpoint:** `PUT /auth/change-password`
- **Access Level:** Authenticated (Self)
- **Description:** Updates the user's password. Requires current password verification and enforces NIST SP 800-63B complexity standards (minimum 8 characters, alphanumeric + symbols).

### 2.4 User Administration Endpoints (`/users`)
- **`GET /users/`:** List all registered users (Restricted to `cdac_officer`).
- **`POST /users/`:** Provision a new institutional user with designated RBAC role.
- **`GET /users/{user_id}`:** Retrieve detailed user profile by ID.
- **`PUT /users/{user_id}`:** Update role assignment or institutional attributes.
- **`DELETE /users/{user_id}`:** Deactivate / remove user account.

---

## 3. Vulnerability Report Ingestion & Management (`/reports`)

### 3.1 Upload & Parse Penetration Test Report
- **Endpoint:** `POST /reports/upload`
- **Access Level:** `cdac_officer`, `security_analyst`
- **Content-Type:** `multipart/form-data`
- **Description:** Ingests external VAPT security assessment reports in PDF, DOCX, TXT, or image format. Automatically extracts vulnerability titles, severity classifications, CVSS scores, affected endpoints, descriptions, and mitigation advice.
- **Form Parameters:**
  - `file`: Binary file stream (Max size: 50 MB; Supported types: `.pdf`, `.docx`, `.txt`, `.png`, `.jpg`).
- **Response (200 OK):**
```json
{
  "message": "Report parsed and vulnerabilities imported successfully",
  "report_id": 14,
  "filename": "VAPT_Security_Assessment_2026.pdf",
  "vulnerabilities_extracted": 12,
  "severity_breakdown": {
    "CRITICAL": 2,
    "HIGH": 4,
    "MEDIUM": 5,
    "LOW": 1
  }
}
```

### 3.2 List All Ingested Reports
- **Endpoint:** `GET /reports/`
- **Access Level:** Authenticated
- **Query Parameters:** `skip` (int, default 0), `limit` (int, default 50).
- **Description:** Returns paginated list of ingested reports with aggregate vulnerability counters.

### 3.3 Download Professional PDF Report
- **Endpoint:** `GET /reports/{report_id}/download`
- **Access Level:** Authenticated
- **Response:** Binary Stream (`application/pdf`) with `Content-Disposition: attachment; filename="VAPT_Report_14.pdf"`.
- **Description:** Generates an executive-level, publication-quality PDF report containing security scorecards, OWASP category distributions, and remediation guidance.

---

## 4. Multi-Language Static Code Analysis (`/source-code`)

### 4.1 Ingest & Analyze Source Code Archive
- **Endpoint:** `POST /source-code/analyze`
- **Access Level:** `cdac_officer` (Restricted clearance for proprietary code)
- **Content-Type:** `multipart/form-data`
- **Form Parameters:**
  - `file`: Uploaded `.zip` archive containing project source files.
  - `project_name`: String identifier for the codebase.
- **Defensive Safeguards:**
  - Strict anti-ZipSlip canonical path resolution.
  - Decompression bomb threshold: 150 MB unpacked size, 2000 total files quota.
- **Analysis Mechanics:** Invokes pure AST parsers across Python (`ast.NodeVisitor`), JavaScript, Java, PHP, Go, C/C++, and C#. Identifies SQL injections, Command injections, SSRF, Hardcoded Secrets, Insecure Deserialization, and Path Traversal.
- **Response (200 OK):**
```json
{
  "analysis_id": 7,
  "project_name": "Core_Banking_Microservice",
  "files_analyzed": 64,
  "total_findings": 8,
  "findings": [
    {
      "id": 21,
      "vulnerability_title": "SQL Injection via String Concatenation",
      "severity": "CRITICAL",
      "cwe_id": "CWE-89",
      "file_path": "services/account_service.py",
      "line_number": 142,
      "code_snippet": "cursor.execute(\"SELECT * FROM users WHERE id = \" + user_input)",
      "language": "python",
      "framework": "psycopg2"
    }
  ]
}
```

### 4.2 List Historical Analyses
- **Endpoint:** `GET /source-code/analyses`
- **Access Level:** `cdac_officer`
- **Description:** Lists previous static code analysis runs with execution timestamps, file counts, and severity summaries.

---

## 5. Ground-Truth Correlation & AI Remediation (`/api`)

### 5.1 Combined Cross-Source Correlation Analysis
- **Endpoint:** `POST /api/analyze/combined`
- **Access Level:** `cdac_officer`, `security_analyst`
- **Content-Type:** `multipart/form-data`
- **Form Parameters:**
  - `report_file`: Pentest assessment report (`.pdf`, `.docx`).
  - `source_code_file`: Source repository archive (`.zip`).
- **Correlation Logic (Flow 3):**
  - Correlates black-box penetration findings against white-box AST static findings.
  - Classifies findings into:
    - **Confirmed Active Vulnerabilities:** Present in both pentest report and source code AST.
    - **Report False Positives:** Pentest claims that do not exist in the source code.
    - **Missed Code Vulnerabilities:** Critical code flaws missed during manual penetration testing.

### 5.2 Framework-Aware AI Remediation Generation
- **Endpoint:** `POST /api/remediation/generate`
- **Access Level:** `cdac_officer`, `security_analyst`
- **Request Body (JSON):**
```json
{
  "vulnerability_title": "SQL Injection in User Search",
  "cwe_id": "CWE-89",
  "severity": "CRITICAL",
  "language": "python",
  "framework": "FastAPI / SQLAlchemy",
  "vulnerable_code": "results = db.execute(f\"SELECT * FROM users WHERE name LIKE '%{query}%'\")"
}
```
- **Response (200 OK):**
```json
{
  "ai_remediation": "Replace dynamic query formatting with SQLAlchemy parameterized bound variables.",
  "secure_code": "results = db.execute(select(User).where(User.name.ilike(f'%{query}%'))).scalars().all()",
  "implementation_steps": [
    "Step 1: Import select construct from sqlalchemy",
    "Step 2: Replace raw SQL string formatting with parameterized expressions",
    "Step 3: Enforce strict input validation on query parameters"
  ],
  "verification_steps": [
    "Step 1: Test with payload ' OR '1'='1 to ensure query escaping",
    "Step 2: Execute automated unit test suite with SQL injection vectors"
  ]
}
```

---

## 6. Knowledge Base & Security Audit Logging

### 6.1 Security Knowledge Base Endpoints (`/knowledge-base`)
- **`GET /knowledge-base/`:** Returns comprehensive repository of Common Weakness Enumeration (CWE) records, OWASP Top 10 mappings, severity profiles, and remediation blueprints.
- **`GET /knowledge-base/{cwe_id}`:** Retrieves granular technical specifications for a designated CWE identifier (e.g. `CWE-89`, `CWE-79`, `CWE-78`).

### 6.2 Security Audit Trail Endpoints (`/logs`)
- **`GET /logs/`:** Retrieves immutable audit records recording all security events, file uploads, authentication attempts, code scans, and role modifications.
- **Audit Ledger Properties:** Log ID, user timestamp, operator identity, IP address, operational event type, subsystem category, and outcome status (`Success` or `Failed`).

---

## 7. HTTP Status Codes & Error Handling Matrix

| HTTP Code | Canonical Reason | Trigger Condition & Remediation |
| :---: | :--- | :--- |
| **`200 OK`** | Success | Request completed successfully; payload returned in body. |
| **`201 Created`** | Resource Created | New record (user, report, vulnerability) successfully created. |
| **`400 Bad Request`** | Client Syntax Error | Malformed JSON payload, unsupported file format, or decompression error. |
| **`401 Unauthorized`** | Authentication Missing | Missing, expired, or invalid JWT Bearer token in Authorization header. |
| **`403 Forbidden`** | Insufficient Clearance | User role lacks C-DAC clearance level required for the requested resource. |
| **`404 Not Found`** | Resource Missing | Specified Report ID, Analysis ID, or Vulnerability ID does not exist. |
| **`422 Unprocessable`** | Schema Violation | Pydantic data validation failed for one or more fields. |
| **`500 Server Error`** | Internal Failure | Unhandled backend exception; logged to administrative audit ledger. |
