# Development Checklist

Progress tracker across milestones. Items are checked off once implemented and passing automated checks.

## 1. Foundation, Database & Synthetic Fixtures
- [x] Repo layout, Apache-2.0 license, `.env.example`, `.gitignore`
- [x] Python 3.12 backend setup (`pyproject.toml`, `uv.lock`, Ruff, strict Mypy, Bandit, Pytest)
- [x] Shared domain models and protocols (`cloudsentinel.domain`)
- [x] Environment config with production safety checks and JSON log redaction
- [x] SQLAlchemy 2.0 schema (9 tables) and initial Alembic migration (`0001_initial_schema`)
- [x] FastAPI app skeleton (`/health/live`, `/health/ready`, RFC 7807 errors, security headers)
- [x] Synthetic fixtures (`vulnerable_enterprise`, `secure_baseline`) covering all core AWS resource types plus ground-truth expectations
- [x] Multi-stage Dockerfiles and `docker-compose.yml`
- [x] GitHub Actions CI (PostgreSQL 16 migrations & tests, linting, typecheck, Bandit, Docker build)

## 2. Resource Discovery, Auth & Inventory API
- [x] `DemoResourceProvider` and fixture snapshot loader
- [x] Auth service (Argon2id, JWT access + rotating HttpOnly refresh tokens, RBAC)
- [x] Environments, scans, and resource inventory `/api/v1` endpoints with audit logging

## 3. IAM & Network Security Analysis
- [x] Indexed `AnalysisContext` and `RuleRegistry`
- [x] IAM policy and privilege-escalation analyzer
- [x] CIDR, route table -> IGW, and port exposure analyzer
- [x] Detection rules validated against `vulnerable_enterprise` and `secure_baseline`

## 4. Attack Path Graph Engine
- [x] NetworkX `MultiDiGraph` builder (structural vs. exploitable edge layers)
- [x] Conditioned transition evaluators and bounded path search
- [x] Attack paths and graph projection API endpoints

## 5. Risk Scoring & Advisory Remediation
- [ ] Explainable risk scoring engine and `docs/risk-scoring.md`
- [ ] Parameterized advisory remediation templates (AWS CLI + Terraform)
- [ ] Dashboard summary, trend, and scan comparison APIs

## 6. Frontend Dashboard
- [ ] React + TypeScript + Vite + Tailwind app setup
- [ ] Auth flow, dashboard charts (Recharts), interactive attack-path graph (React Flow), findings, remediation, inventory, and scan diff views
- [ ] Vitest unit tests and Playwright E2E suite against a running backend

## 7. Real AWS Read-Only Integration & Terraform
- [ ] Multi-region read-only Boto3 collectors with pagination, retries, and graceful `AccessDenied` handling
- [ ] Mocked AWS test suite (`moto`) and static read-only call guard
- [ ] Terraform modules for the least-privilege IAM policy and optional AWS test lab

## 8. Security Hardening, Docs & Release
- [ ] Security test suite (RBAC, input validation, headers, log redaction)
- [ ] Security CI checks (Bandit, `pip-audit`, `npm audit`, Trivy)
- [ ] Complete README, architecture diagrams, known limitations, and `v1.0.0` tag
