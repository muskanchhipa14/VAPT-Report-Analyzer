# Database Design Document (DDD)
## Intelligent VAPT Report Analyzer & AI Remediation Engine
### Relational Data Modeling, Schema Specifications, Governance & Performance Architecture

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
| **Document Title** | Database Design Document (DDD) — Relational Schema & Governance |
| **Document Version** | 1.0.0 (Capstone Database Architecture Baseline) |
| **Project Group** | GROUP VII — B.Tech. CSE (Banasthali Vidyapith) |
| **Target Audience** | Academic Evaluators, Database Architects, DevSecOps Engineers, C-DAC Security Officers |
| **Primary DBMS** | SQLite 3 (Development & Standalone) / PostgreSQL 15+ (Production Enterprise) |
| **ORM Framework** | SQLAlchemy 2.0 (Declarative Base, Context-Managed Sessions) |
| **Security Standards** | C-DAC Security Guidelines (RBAC), OWASP Top 10 (2021), MITRE CWE, ISO/IEC 27001 |

---

## Table of Contents

1. [Executive Overview & Data Architecture Goals](#1-executive-overview--data-architecture-goals)
2. [Dual-DBMS Architecture & Connection Strategy](#2-dual-dbms-architecture--connection-strategy)
3. [Conceptual & Logical Data Models](#3-conceptual--logical-data-models)
   - [3.1 Domain Boundaries & Entity Categorization](#31-domain-boundaries--entity-categorization)
   - [3.2 Entity-Relationship Diagram (ERD)](#32-entity-relationship-diagram-erd)
   - [3.3 Entity Relationship & Cardinality Matrix](#33-entity-relationship--cardinality-matrix)
4. [Physical Schema & Comprehensive Data Dictionary](#4-physical-schema--comprehensive-data-dictionary)
   - [4.1 Table: users](#41-table-users)
   - [4.2 Table: reports](#42-table-reports)
   - [4.3 Table: vulnerabilities](#43-table-vulnerabilities)
   - [4.4 Table: source_code_analyses](#44-table-source_code_analyses)
   - [4.5 Table: source_code_findings](#45-table-source_code_findings)
   - [4.6 Table: knowledge_base](#46-table-knowledge_base)
   - [4.7 Table: audit_logs](#47-table-audit_logs)
5. [Indexing, Query Performance & Access Patterns](#5-indexing-query-performance--access-patterns)
6. [Dynamic Schema Evolution & Migration Architecture](#6-dynamic-schema-evolution--migration-architecture)
7. [Database Security, RBAC Linkage & Integrity Constraints](#7-database-security-rbac-linkage--integrity-constraints)
8. [High Availability, Backup & Disaster Recovery](#8-high-availability-backup--disaster-recovery)
9. [Academic Attestation & Sign-Off](#9-academic-attestation--sign-off)

---

## 1. Executive Overview & Data Architecture Goals

The **Intelligent VAPT Report Analyzer & AI Remediation Engine** processes, correlates, and stores heterogeneous cybersecurity findings originating from unstructured penetration testing reports (`.pdf`, `.docx`, images) and Abstract Syntax Tree (AST) static source code scans across multiple programming languages.

To achieve maximum efficiency, data integrity, and compliance, the data architecture enforces five fundamental objectives:
1. **Relational Integrity**: Strict referential integrity guarantees that code-level findings and report vulnerabilities maintain direct parent linkage with cascading deletions to prevent orphaned records.
2. **Context-Aware Remediation Persistence**: Stores multi-dimensional AI remediation payloads—including root-cause explanations (`why_vulnerable`), verified replacement code (`secure_code`), structured implementation steps, and verification checklists.
3. **Sub-Millisecond Query Response**: Strategic indexing on foreign keys (`user_id`, `analysis_id`), unique attributes (`email`, `cwe_id`), and report names guarantees rapid filtering across large datasets.
4. **Zero-Trust Compliance & Auditability**: An immutable append-only audit trail (`audit_logs`) records all critical actions (authentications, scans, report downloads, and access rejections) to satisfy C-DAC confidentiality guidelines.
5. **Zero-Downtime Dynamic Evolution**: Self-healing runtime schema validation verifies column presence and performs automated non-destructive schema migrations during startup.

---

## 2. Dual-DBMS Architecture & Connection Strategy

The persistence layer is architected to operate transparently across two database engines without modifying application logic:

| Dimension | SQLite 3 (Development & Standalone) | PostgreSQL 15+ (Production Enterprise) |
| :--- | :--- | :--- |
| **Driver / Protocol** | `sqlite:///./vapt.db` via standard library `sqlite3` | `postgresql+psycopg2://user:pass@host/dbname` |
| **Deployment Mode** | Embedded, serverless, single-file database | High-availability distributed client-server cluster |
| **Threading Model** | Single-writer / Multi-reader (`check_same_thread=False`) | Multi-process concurrent MVCC transactions |
| **Connection Pooling** | `NullPool` / `StaticPool` (File-based locking) | `QueuePool` (Max pool size 20, overflow 10, timeout 30s) |
| **Target Environment** | Local developer laptops, CI/CD testing, air-gapped demo | Enterprise C-DAC cloud infrastructure, Kubernetes clusters |

### Connection Lifecycle Management
SQLAlchemy session management is centralized in `backend/app/core/database.py` using dependency injection:
```python
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
```
FastAPI endpoints declare `db: Session = Depends(get_db)` to ensure deterministic transaction isolation and guaranteed connection closure, preventing memory leaks and connection exhaustion.

---

## 3. Conceptual & Logical Data Models

### 3.1 Domain Boundaries & Entity Categorization

The database is partitioned into five distinct domain clusters:

```text
Database Domain Clusters
├── 1. Identity & Access Management (IAM)
│   └── users: User accounts, bcrypt passwords, C-DAC RBAC clearance roles.
├── 2. Report Ingestion Subsystem
│   ├── reports: Ingested VAPT documents and processing lifecycle state.
│   └── vulnerabilities: Parsed vulnerability findings with AI remediations.
├── 3. Static Application Security Testing (SAST) Subsystem
│   ├── source_code_analyses: Metadata & aggregate metrics for code scans.
│   └── source_code_findings: Granular line-level AST findings & secure fixes.
├── 4. Security Knowledge Taxonomy
│   └── knowledge_base: Pre-seeded 39+ canonical CWE vulnerabilities & OWASP mappings.
└── 5. Compliance & Regulatory Ledger
    └── audit_logs: Append-only ledger recording all security events & access violations.
```

---

### 3.2 Entity-Relationship Diagram (ERD)

```mermaid
erDiagram
    USERS ||--o{ REPORTS : "uploads (user_id)"
    USERS ||--o{ SOURCE_CODE_ANALYSES : "conducts (user_id)"
    USERS ||--o{ AUDIT_LOGS : "triggers (user_name)"
    
    REPORTS ||--o{ VULNERABILITIES : "contains (report_name)"
    SOURCE_CODE_ANALYSES ||--o{ SOURCE_CODE_FINDINGS : "has_many (analysis_id) [CASCADE]"
    
    KNOWLEDGE_BASE ||--o{ VULNERABILITIES : "enriches (cwe_id)"
    KNOWLEDGE_BASE ||--o{ SOURCE_CODE_FINDINGS : "enriches (cwe_id)"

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
        string status "Completed | Failed"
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
        string severity "Critical | High | Medium | Low"
        string confidence "High | Medium | Low"
        text matched_code
        text code_snippet
        text suggested_fix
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

### 3.3 Entity Relationship & Cardinality Matrix

| Parent Entity | Child Entity | Relationship | Foreign Key | Cascade Behavior | Business Rule |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `users` | `reports` | 1 : N | `reports.user_id` | Set NULL / Restrict | Users manage their own uploaded reports. |
| `users` | `source_code_analyses`| 1 : N | `source_code_analyses.user_id` | Set NULL / Restrict | SAST scans are tracked per authenticated user. |
| `reports` | `vulnerabilities` | 1 : N | Logical (`report_name`) | Application Cascade | Reports contain multiple vulnerability findings. |
| `source_code_analyses` | `source_code_findings`| 1 : N | `source_code_findings.analysis_id` | `cascade="all, delete-orphan"` | Deleting a SAST scan automatically purges all findings. |
| `knowledge_base` | `vulnerabilities` | 1 : N | Logical (`cwe_id`) | None (Reference) | Vulnerabilities pull remediation metadata from KB. |
| `knowledge_base` | `source_code_findings`| 1 : N | Logical (`cwe_id`) | None (Reference) | SAST findings are enriched with OWASP Top 10 data. |
| `users` | `audit_logs` | 1 : N | Logical (`user_name`) | None (Immutable) | Audit log events persist even if a user is deleted. |

---

## 4. Physical Schema & Comprehensive Data Dictionary

### 4.1 Table: `users`
Persists system accounts, hashed credentials, and C-DAC organizational clearance roles.

| Column Name | SQL Type | Nullable | Key / Constraint | Default | Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `id` | `INTEGER` | No | PK, Auto-increment | — | Unique user identifier. Indexed via `ix_users_id`. |
| `name` | `VARCHAR` | No | — | — | Full display name of the user. |
| `email` | `VARCHAR` | No | Unique (`UNIQUE (email)`) | — | User email address used as login credential. |
| `password` | `VARCHAR` | No | — | — | Password hash generated via Passlib Bcrypt. |
| `role` | `VARCHAR` | Yes | — | `'user'` | Normalized RBAC role: `cdac_officer`, `security_analyst`, or `user`. |

---

### 4.2 Table: `reports`
Tracks uploaded penetration testing assessment reports and processing lifecycle state.

| Column Name | SQL Type | Nullable | Key / Constraint | Default | Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `id` | `INTEGER` | No | PK, Auto-increment | — | Unique report identifier. Indexed via `ix_reports_id`. |
| `filename` | `VARCHAR` | No | — | — | Name of the uploaded report (`.pdf`, `.docx`, etc.). |
| `status` | `VARCHAR` | Yes | — | `'Uploaded'` | Processing state: `'Uploaded'`, `'Completed'`, `'Failed'`. |
| `vulnerabilities_count` | `INTEGER` | Yes | — | `0` | Total number of extracted vulnerabilities. |
| `user_id` | `INTEGER` | Yes | FK -> `users.id` | `NULL` | Owner user ID. Indexed via `ix_reports_user_id`. |

---

### 4.3 Table: `vulnerabilities`
Stores individual vulnerability findings extracted from VAPT reports, enriched with AI remediations.

| Column Name | SQL Type | Nullable | Key / Constraint | Default | Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `id` | `INTEGER` | No | PK, Auto-increment | — | Unique vulnerability record ID. Indexed via `ix_vulnerabilities_id`. |
| `report_name` | `VARCHAR` | No | — | — | Originating report filename. |
| `vulnerability_name` | `VARCHAR` | No | — | — | Name of vulnerability (e.g. "SQL Injection"). |
| `severity` | `VARCHAR` | No | — | — | Flaw severity: `'Critical'`, `'High'`, `'Medium'`, `'Low'`. |
| `cwe_id` | `VARCHAR` | No | — | — | Canonical Common Weakness Enumeration ID (e.g. `'CWE-89'`). |
| `file_name` | `VARCHAR` | Yes | — | `NULL` | Referenced vulnerable file path. |
| `line_number` | `INTEGER` | Yes | — | `NULL` | Extracted line number within target file. |
| `status` | `VARCHAR` | Yes | — | `'Open'` | Triage state: `'Open'`, `'Resolved'`. |
| `cve_id` | `VARCHAR` | Yes | — | `NULL` | Common Vulnerabilities and Exposures ID if identified. |
| `language` | `VARCHAR` | Yes | — | `NULL` | Programming language inferred from target file. |
| `framework` | `VARCHAR` | Yes | — | `NULL` | Detected web/database framework. |
| `evidence` | `TEXT` | Yes | — | `NULL` | Extracted snippet, URL parameter, or scanner log. |
| `why_vulnerable` | `TEXT` | Yes | — | `NULL` | AI-generated root-cause technical explanation. |
| `ai_remediation` | `TEXT` | Yes | — | `NULL` | Framework-specific AI remediation guidance. |
| `secure_code` | `TEXT` | Yes | — | `NULL` | Safe replacement code implementing parameterization. |
| `implementation_steps` | `TEXT` | Yes | — | `NULL` | JSON string array of step-by-step remediation actions. |
| `verification_steps` | `TEXT` | Yes | — | `NULL` | JSON string array of test commands to verify the fix. |

---

### 4.4 Table: `source_code_analyses`
Maintains historical records of static source code scans with aggregated severity metrics.

| Column Name | SQL Type | Nullable | Key / Constraint | Default | Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `id` | `INTEGER` | No | PK, Auto-increment | — | Unique analysis run identifier. Indexed via `ix_source_code_analyses_id`. |
| `project_name` | `VARCHAR` | No | — | — | User-supplied or derived project name. |
| `filename` | `VARCHAR` | No | — | — | Uploaded archive name (e.g. `'backend.zip'`) or source file. |
| `status` | `VARCHAR` | Yes | — | `'Completed'` | Scan status: `'Completed'`, `'Failed'`. |
| `files_scanned` | `INTEGER` | Yes | — | `0` | Number of source files inspected. |
| `lines_scanned` | `INTEGER` | Yes | — | `0` | Total lines of code evaluated. |
| `vulnerabilities_count` | `INTEGER` | Yes | — | `0` | Total number of security flaws identified. |
| `critical_count` | `INTEGER` | Yes | — | `0` | Number of Critical severity findings. |
| `high_count` | `INTEGER` | Yes | — | `0` | Number of High severity findings. |
| `medium_count` | `INTEGER` | Yes | — | `0` | Number of Medium severity findings. |
| `low_count` | `INTEGER` | Yes | — | `0` | Number of Low severity findings. |
| `user_id` | `INTEGER` | Yes | FK -> `users.id` | `NULL` | User who initiated the scan. Indexed via `ix_source_code_analyses_user_id`. |
| `created_at` | `DATETIME` | Yes | — | `utcnow()` | Timestamp when scan was completed. |

---

### 4.5 Table: `source_code_findings`
Stores granular AST findings linked to parent analysis, containing code snippets and fixes.

| Column Name | SQL Type | Nullable | Key / Constraint | Default | Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `id` | `INTEGER` | No | PK, Auto-increment | — | Unique finding ID. Indexed via `ix_source_code_findings_id`. |
| `analysis_id` | `INTEGER` | No | FK -> `source_code_analyses.id` | — | Parent scan ID. Indexed via `ix_source_code_findings_analysis_id`. |
| `file_name` | `VARCHAR` | No | — | — | Relative path of the vulnerable file. |
| `line_number` | `INTEGER` | No | — | `1` | Exact line number of identified AST violation. |
| `language` | `VARCHAR` | No | — | — | Normalized language: `'python'`, `'javascript'`, `'java'`, etc. |
| `vulnerability_name` | `VARCHAR` | No | — | — | Standardized flaw name. |
| `cwe_id` | `VARCHAR` | No | — | — | Common Weakness Enumeration ID (`'CWE-89'`). |
| `severity` | `VARCHAR` | No | — | `'Medium'` | `'Critical'`, `'High'`, `'Medium'`, `'Low'`. |
| `confidence` | `VARCHAR` | No | — | `'Medium'` | Detection confidence: `'High'`, `'Medium'`, `'Low'`. |
| `matched_code` | `TEXT` | Yes | — | `NULL` | Exact vulnerable source code line. |
| `code_snippet` | `TEXT` | Yes | — | `NULL` | Multi-line code context surrounding the flaw. |
| `suggested_fix` | `TEXT` | Yes | — | `NULL` | Baseline suggested secure implementation. |
| `description` | `TEXT` | Yes | — | `NULL` | Knowledge Base vulnerability description. |
| `remediation` | `TEXT` | Yes | — | `NULL` | General remediation guidelines. |
| `recommendation` | `TEXT` | Yes | — | `NULL` | Security recommendation notes. |
| `owasp_category` | `VARCHAR` | Yes | — | `NULL` | OWASP Top 10 category (e.g. `'A03:2021-Injection'`). |
| `framework` | `VARCHAR` | Yes | — | `NULL` | Detected framework (e.g. `'FastAPI'`, `'React'`). |
| `why_vulnerable` | `TEXT` | Yes | — | `NULL` | Technical explanation of the flaw mechanics. |
| `ai_remediation` | `TEXT` | Yes | — | `NULL` | Context-aware, language-specific fix explanation. |
| `secure_code` | `TEXT` | Yes | — | `NULL` | Verified drop-in replacement code snippet. |
| `implementation_steps` | `TEXT` | Yes | — | `NULL` | Step-by-step implementation guide (JSON string array). |
| `verification_steps` | `TEXT` | Yes | — | `NULL` | Testing and verification instructions (JSON string array). |
| `created_at` | `DATETIME` | Yes | — | `utcnow()` | Record creation timestamp. |

---

### 4.6 Table: `knowledge_base`
Pre-seeded security taxonomy containing 39+ canonical CWE vulnerabilities mapped to OWASP Top 10 (2021).

| Column Name | SQL Type | Nullable | Key / Constraint | Default | Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `id` | `INTEGER` | No | PK, Auto-increment | — | Unique KB item ID. Indexed via `ix_knowledge_base_id`. |
| `cwe_id` | `VARCHAR` | No | Unique (`ix_knowledge_base_cwe_id`) | — | Canonical CWE ID (e.g. `'CWE-89'`). |
| `vulnerability_name` | `VARCHAR` | No | — | — | Canonical vulnerability title. |
| `severity` | `VARCHAR` | Yes | — | `'Medium'` | Baseline flaw severity. |
| `owasp_category` | `VARCHAR` | Yes | — | `'General Security'` | OWASP Top 10 2021 classification. |
| `capec_id` | `VARCHAR` | Yes | — | `'N/A'` | Common Attack Pattern Enumeration and Classification ID. |
| `description` | `TEXT` | No | — | — | In-depth technical explanation of the vulnerability. |
| `recommendations` | `TEXT` | Yes | — | `NULL` | Prevention recommendations. |
| `remediation` | `TEXT` | Yes | — | `NULL` | Specific engineering mitigation steps. |

---

### 4.7 Table: `audit_logs`
Immutable compliance event ledger recording logins, scans, downloads, and unauthorized access denials.

| Column Name | SQL Type | Nullable | Key / Constraint | Default | Description |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `id` | `INTEGER` | No | PK, Auto-increment | — | Unique audit event ID. Indexed via `ix_audit_logs_id`. |
| `user_name` | `VARCHAR` | No | — | — | Username or email of actor who triggered the event. |
| `action` | `VARCHAR` | No | — | — | Action performed (e.g. `'Login Success'`, `'SAST Scan Completed'`). |
| `module` | `VARCHAR` | No | — | — | Subsystem: `'Auth'`, `'Reports'`, `'SAST Scanner'`, `'Access Control'`. |
| `status` | `VARCHAR` | No | — | — | Outcome: `'Success'`, `'Failed'`, `'Denied'`. |
| `timestamp` | `DATETIME` | Yes | — | `utcnow()` | UTC event timestamp. |

---

## 5. Indexing, Query Performance & Access Patterns

### 5.1 Physical Index Inventory

The database engine maintains the following B-tree indexes:

```sql
-- Primary Key & Unique Indexes
CREATE INDEX ix_users_id ON users (id);
CREATE UNIQUE INDEX sqlite_autoindex_users_1 ON users (email);
CREATE INDEX ix_reports_id ON reports (id);
CREATE INDEX ix_vulnerabilities_id ON vulnerabilities (id);
CREATE INDEX ix_source_code_analyses_id ON source_code_analyses (id);
CREATE INDEX ix_source_code_findings_id ON source_code_findings (id);
CREATE INDEX ix_knowledge_base_id ON knowledge_base (id);
CREATE UNIQUE INDEX ix_knowledge_base_cwe_id ON knowledge_base (cwe_id);
CREATE INDEX ix_audit_logs_id ON audit_logs (id);

-- Foreign Key & Join Performance Indexes
CREATE INDEX ix_reports_user_id ON reports (user_id);
CREATE INDEX ix_source_code_analyses_user_id ON source_code_analyses (user_id);
CREATE INDEX ix_source_code_findings_analysis_id ON source_code_findings (analysis_id);
```

### 5.2 Critical Query Access Patterns & Time Complexity

| Query Operation | Filter / Join Condition | Index Utilized | Complexity | Target Latency |
| :--- | :--- | :--- | :---: | :---: |
| **User Authentication** | `WHERE email = :email` | `sqlite_autoindex_users_1` | $\mathcal{O}(1)$ | $< 2\text{ ms}$ |
| **Fetch Findings by Analysis**| `WHERE analysis_id = :analysis_id` | `ix_source_code_findings_analysis_id` | $\mathcal{O}(\log N)$ | $< 5\text{ ms}$ |
| **Knowledge Base CWE Lookup** | `WHERE cwe_id = :cwe_id` | `ix_knowledge_base_cwe_id` | $\mathcal{O}(1)$ | $< 1\text{ ms}$ |
| **User Reports Retrieval** | `WHERE user_id = :user_id` | `ix_reports_user_id` | $\mathcal{O}(\log N)$ | $< 3\text{ ms}$ |
| **Audit Log Compliance Stream**| `ORDER BY timestamp DESC LIMIT 100`| Sequential Scan / PK Index | $\mathcal{O}(K)$ | $< 8\text{ ms}$ |

---

## 6. Dynamic Schema Evolution & Migration Architecture

### 6.1 The Self-Healing Schema Pattern
To ensure seamless deployment across varied development and production setups without requiring external migration tooling, the platform utilizes a self-healing schema startup routine (`_ensure_sqlite_columns()` in `main.py`).

Upon application boot:
1. The engine inspects SQLite table metadata via `PRAGMA table_info(vulnerabilities)` and `PRAGMA table_info(source_code_findings)`.
2. Missing columns required for extended AI remediation (e.g. `why_vulnerable`, `ai_remediation`, `secure_code`, `implementation_steps`, `verification_steps`) are dynamically added using non-destructive `ALTER TABLE ADD COLUMN` DDL operations.
3. Default C-DAC user accounts and pre-seeded Knowledge Base items are initialized within the same startup transaction.

---

## 7. Database Security, RBAC Linkage & Integrity Constraints

### 7.1 Confidentiality & Access Control Linkage
In compliance with C-DAC confidentiality directives:
* **Role Verification**: Access to `source_code_analyses` and `source_code_findings` is strictly gated by the `require_source_code_access` dependency. Standard users (`role = 'user'`) are blocked from reading or querying proprietary code findings.
* **Audit Enforcement**: Any unauthorized attempt to query source code findings triggers an immediate `INSERT INTO audit_logs (action, module, status)` event marked with status `'Denied'`.

### 7.2 Password Security
User passwords stored in `users.password` are hashed using Passlib's Bcrypt context with work factor 12. Plaintext credentials are never persisted to disk or emitted in error logs.

---

## 8. High Availability, Backup & Disaster Recovery

### 8.1 SQLite Operational Maintenance
* **Vacuuming**: Run periodically via `VACUUM;` to reclaim disk space and defragment B-tree pages after large archive deletions.
* **Hot Backups**: Safe snapshot backups utilizing the SQLite Online Backup API (`sqlite3_backup_init`) prevent locked-database corruption during active analysis scans.

### 8.2 Enterprise PostgreSQL Topology
For production deployments, the architecture supports:
* **Active-Passive Replication**: Primary read-write node with streaming synchronous replication to a standby node.
* **Connection Pooling**: PgBouncer sitting before PostgreSQL to manage up to 5,000 concurrent client connections with minimal memory overhead.

---

## 9. Academic Attestation & Sign-Off

This Database Design Document has been developed by **GROUP VII** as part of the academic requirements for Bachelor of Technology (B.Tech.) in Computer Science and Engineering at **Banasthali Vidyapith** for the Academic Session **2026–2027**.

| Entity | Role & Attestation | Status |
| :--- | :--- | :--- |
| **Muskan Chhipa** (2316474) | Database Architecture & Schema Design | *Verified* |
| **Nandini Sharma** (2316480) | Query Optimization & Indexing Strategy | *Verified* |
| **Priya Agarwal** (2316510) | Security & Audit Governance Implementation | *Verified* |
| **Banasthali Vidyapith** | Department of Computer Science & Engineering | *Submitted* |
