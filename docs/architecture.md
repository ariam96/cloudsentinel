# CloudSentinel Architecture

## Overview

CloudSentinel is a modular Cloud Security Posture Management (CSPM) and Attack Path Analysis platform targeting AWS environments. It separates **resource discovery**, **deterministic security detection**, **explicitly conditioned attack-path graph analysis**, **explainable risk scoring**, **advisory remediation**, **persistence**, and **presentation** via strict immutable domain contracts (`cloudsentinel.domain`).

```mermaid
flowchart TB
    subgraph Client["Frontend SPA (React + TypeScript + Vite)"]
        UI_Dash["Dashboard & Trends (Recharts)"]
        UI_Graph["Attack Path Explorer (React Flow)"]
        UI_Inv["Resource Inventory & Findings"]
    end

    subgraph API["API Layer (FastAPI + Pydantic v2)"]
        AuthMW["JWT / Cookie Auth + RBAC"]
        Routers["REST Routers (/api/v1/*)"]
        ErrMW["RFC 7807 Errors + Redacting Logger"]
    end

    subgraph Core["Deterministic Analysis Core"]
        Disc["Module A: Discovery"]
        IAM["Module B: IAM Analyzer"]
        Net["Module C: Network Exposure"]
        Rules["Module D: Detection Engine"]
        Graph["Module E: NetworkX Attack Paths"]
        Score["Module F: Risk Scoring"]
        Rem["Module G: Advisory Remediation"]
    end

    subgraph Providers["Resource Providers"]
        Demo["DemoResourceProvider (Fixtures)"]
        AWS["AwsResourceProvider (Read-Only Boto3)"]
    end

    subgraph DB["Persistence (SQLAlchemy 2.0 + Alembic)"]
        PG[("PostgreSQL 16")]
    end

    Client --> AuthMW --> Routers --> Core
    Disc --> Demo
    Disc --> AWS
    Core --> DB
```

## Module Boundaries

| Module | Package | Responsibility |
| :--- | :--- | :--- |
| Domain Contracts | `cloudsentinel.domain` | Frozen Pydantic models, enums, and `Protocol` interfaces shared by all layers. Zero dependencies on sibling modules. |
| Discovery (Module A) | `cloudsentinel.discovery` | `DemoResourceProvider` (synthetic fixtures) and `AwsResourceProvider` (multi-region read-only Boto3 collectors). |
| Security Detection (Modules B, C, D) | `cloudsentinel.detection` | Deterministic `RuleRegistry`, IAM policy/privilege-escalation analyzer, and 3-factor CIDR/RouteTable/IGW network exposure analyzer. |
| Attack Path Engine (Module E) | `cloudsentinel.graph` | `NetworkX` `MultiDiGraph` separating structural topology edges from explicitly verified exploitable transition edges. |
| Risk Scoring (Module F) | `cloudsentinel.scoring` | Explainable 0–100 mathematical risk & posture scoring formulas emitting full `ScoreBreakdown` payloads. |
| Advisory Remediation (Module G) | `cloudsentinel.remediation` | Safely parameterized AWS CLI and Terraform snippets with operational impact warnings (advisory-only). |
| Persistence | `cloudsentinel.db` | SQLAlchemy 2.0 models across 9 tables with reversible Alembic migrations targeting PostgreSQL 16. |
| API & Auth | `cloudsentinel.api`, `cloudsentinel.services` | FastAPI routers, Argon2id + JWT/HttpOnly cookie authentication, RBAC (`admin`, `analyst`, `viewer`), RFC 7807 Problem Details, and audit logging. |

## Core Security Invariants

1. **Deterministic Security Decisions**: No LLM is used to classify vulnerabilities or assign risk scores.
2. **Read-Only AWS Posture**: AWS collectors invoke an allowlisted set of read-only APIs only and never modify cloud state or collect secret material/customer data.
3. **Explicitly Conditioned Graphs**: Graph adjacency alone never implies exploitability; every exploitable edge records the verified network or IAM authorization conditions (including explicit `Deny` evaluation).
4. **Confirmed vs. Potential Findings**: Confirmed misconfigurations are explicitly separated from heuristic/conditional potential risks.
