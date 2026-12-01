# CloudSentinel Development Checklist

Honest, evidence-backed tracking of implementation and verification status across all 8 phases. Items are only marked complete (`[x]`) after automated tests and checks have actually passed.

## Phase 1: Project Foundation, Docker Compose, Database & Synthetic AWS Fixtures
- [x] Repository structure, Apache-2.0 license, `.env.example`, `.gitignore`
- [x] Backend Python 3.12 project (`pyproject.toml`, `uv.lock`, Ruff, strict Mypy, Pytest)
- [x] Shared domain contracts (`cloudsentinel.domain` enums, models, protocols)
- [x] Secure configuration management with production fail-fast guards & redacting JSON logger
- [x] SQLAlchemy 2.0 schema (9 tables) + Alembic initial migration (`0001_initial_schema`)
- [x] FastAPI foundation (`/health/live`, `/health/ready`, RFC 7807 errors, security headers)
- [x] Synthetic AWS fixtures (`vulnerable_enterprise` + `secure_baseline`) covering all 12 resource types + ground-truth expectations
- [x] Multi-stage Dockerfiles & `docker-compose.yml`
- [x] GitHub Actions CI workflow (PostgreSQL 16 + Alembic + Pytest + Ruff + Mypy + Docker build) — verified on push

## Phase 2: Resource Discovery, Auth & Inventory API
- [ ] `DemoResourceProvider` + snapshot loader
- [ ] Auth service (Argon2id, JWT access + rotating HttpOnly refresh tokens, RBAC)
- [ ] Environments, Scans, and Resource Inventory `/api/v1` endpoints + audit logging

## Phase 3: IAM & Network Security Analysis
- [ ] `AnalysisContext` & extensible `RuleRegistry`
- [ ] IAM Policy & Privilege Escalation Analyzer (Module B)
- [ ] CIDR, Route Table -> IGW & Port Exposure Analyzer (Module C)
- [ ] 20+ deterministic detection rules (Module D) validated against ground-truth fixtures

## Phase 4: Attack Path Graph Engine
- [ ] NetworkX `MultiDiGraph` builder separating structural vs. exploitable edges
- [ ] Conditioned transition evaluators & bounded path discovery (Module E)
- [ ] Attack Paths & Graph Projection APIs

## Phase 5: Risk Scoring & Advisory Remediation
- [ ] Explainable Risk Scoring Engine (Module F) + `docs/risk-scoring.md`
- [ ] Safely parameterized Advisory Remediation Engine (Module G)
- [ ] Dashboard Summary, Trends & Scan Comparison APIs

## Phase 6: Frontend & Interactive Dashboard
- [ ] React + TypeScript + Vite + Tailwind SPA scaffold
- [ ] Auth flow, Dashboard (Recharts), Interactive Attack Path Explorer (React Flow), Findings, Remediation, Inventory & Scan Comparison
- [ ] Vitest unit tests + Playwright E2E suite against live backend

## Phase 7: Real AWS Read-Only Integration & Terraform
- [ ] Multi-region read-only Boto3 collectors for all 12 AWS resource types (pagination, adaptive retries, `AccessDenied` handling)
- [ ] Mocked AWS unit/integration tests + static read-only guard verification
- [ ] Terraform least-privilege IAM policy module + optional synthetic AWS lab module

## Phase 8: Security Hardening, Documentation & Release
- [ ] Dedicated security test suite (RBAC, injection, headers, log redaction)
- [ ] Security CI pipeline (Bandit, pip-audit, npm audit, Trivy)
- [ ] Complete architecture docs, diagrams, README, limitations & `v1.0.0` release
