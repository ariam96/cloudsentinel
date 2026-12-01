# Architecture

CloudSentinel is structured as a modular FastAPI backend backed by PostgreSQL 16, with a React/TypeScript frontend planned on top of the `/api/v1` API. Shared Pydantic models and `Protocol` definitions live in `cloudsentinel.domain` so discovery, detection, graph analysis, scoring, and persistence stay decoupled and easy to test in isolation.

```mermaid
flowchart TB
    subgraph Client["Frontend (React + TypeScript + Vite)"]
        UI_Dash["Dashboard & Trends (Recharts)"]
        UI_Graph["Attack Path Graph (React Flow)"]
        UI_Inv["Inventory & Findings"]
    end

    subgraph API["API Layer (FastAPI)"]
        AuthMW["Auth (JWT / Cookies) & RBAC"]
        Routers["REST Endpoints (/api/v1)"]
        ErrMW["RFC 7807 Errors & Log Redaction"]
    end

    subgraph Core["Analysis Core"]
        Disc["Discovery"]
        IAM["IAM Policy Analyzer"]
        Net["Network Exposure Analyzer"]
        Rules["Detection Engine"]
        Graph["Attack Path Engine (NetworkX)"]
        Score["Risk Scoring"]
        Rem["Advisory Remediation"]
    end

    subgraph Providers["Providers"]
        Demo["Demo Fixtures"]
        AWS["Read-Only Boto3"]
    end

    subgraph DB["Storage (SQLAlchemy 2.0 + Alembic)"]
        PG[("PostgreSQL 16")]
    end

    Client --> AuthMW --> Routers --> Core
    Disc --> Demo
    Disc --> AWS
    Core --> DB
```

## Package layout

| Component | Package | Notes |
| :--- | :--- | :--- |
| Domain models | `cloudsentinel.domain` | Frozen Pydantic models, enums, and protocols shared across layers. |
| Discovery | `cloudsentinel.discovery` | Offline fixture loader (`DemoResourceProvider`) and read-only multi-region AWS collectors (`AwsResourceProvider`). |
| Detection | `cloudsentinel.detection` | Rule registry, IAM policy/privilege-escalation checks, and CIDR/route-table/IGW reachability checks. |
| Attack paths | `cloudsentinel.graph` | NetworkX `MultiDiGraph` separating structural edges from conditioned exploitable transitions. |
| Risk scoring | `cloudsentinel.scoring` | Formula-based 0-100 risk and posture scoring with per-factor breakdowns. |
| Remediation | `cloudsentinel.remediation` | Parameterized AWS CLI and Terraform examples with operational impact notes. |
| Persistence | `cloudsentinel.db` | 9 SQLAlchemy 2.0 tables with reversible Alembic migrations targeting PostgreSQL 16. |
| API & auth | `cloudsentinel.api`, `cloudsentinel.services` | FastAPI routers, Argon2id password hashing, rotating refresh tokens, RBAC, RFC 7807 errors, and audit logs. |

## Design constraints

1. **Deterministic analysis:** Findings and risk scores are computed from static IAM/network rules and documented formulas so every result is reproducible and unit testable.
2. **Read-only AWS access:** Collectors only call read-only metadata APIs (`describe_*`, `list_*`, `get_*`). The platform never modifies AWS resources or downloads object payloads or secrets.
3. **Conditioned attack edges:** Being connected in AWS topology does not mean a resource is exploitable. Each exploitable edge carries the specific network or IAM evidence (including explicit `Deny` checks) that permits the hop.
4. **Confirmed vs. potential findings:** Concrete misconfigurations are tagged `confirmed`; heuristic checks (such as stale keys or condition-gated policies) are tagged `potential`.
