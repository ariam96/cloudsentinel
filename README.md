# CloudSentinel

**Cloud Security Posture Management (CSPM) & Attack Path Analyzer for AWS**

CloudSentinel discovers AWS infrastructure resources, evaluates IAM and network security posture using deterministic detection rules, models explicitly conditioned attack graphs with NetworkX, computes transparent risk scores, and generates advisory remediation guidance.

> **Status:** Active iterative development — see [docs/development-checklist.md](docs/development-checklist.md) for verified module completion status.

## Core Capabilities

- **Dual Operating Modes**:
  - **Demo Mode**: Runs completely offline with two realistic synthetic AWS environments (`vulnerable_enterprise` and `secure_baseline`) — zero AWS credentials or cloud spend required.
  - **AWS Mode (Read-Only)**: Connects via read-only Boto3 APIs / STS AssumeRole without modifying infrastructure or collecting secrets/customer data.
- **Deterministic Security Analysis**: Rule-based IAM policy evaluation (Allow/Deny precedence, wildcards, privilege escalation combinations, risky trust policies) and 3-factor network exposure analysis (public IP + route table to IGW + permissive SG ingress).
- **Attack Path Graph Engine**: Models structural topology separately from explicitly verified exploitable transitions to uncover multi-hop attack chains from exposed entry points to sensitive targets.
- **Transparent Risk Scoring & Advisory Remediation**: Documented mathematical scoring formulas with full score breakdowns and safely parameterized AWS CLI / Terraform guidance (advisory-only by default).

## Repository Layout

```text
cloudsentinel/
├── backend/              # Python 3.12+, FastAPI, SQLAlchemy 2.0, Alembic, NetworkX, Boto3
├── frontend/             # React, TypeScript, Vite, Tailwind CSS, React Flow, Recharts (Phase 6)
├── infra/
│   ├── docker/           # Multi-stage non-root Dockerfiles & Nginx config
│   └── terraform/        # Least-privilege IAM policy & optional AWS test lab (Phase 7)
├── docs/                 # Architecture, risk scoring, security model, checklist
└── docker-compose.yml    # PostgreSQL 16 + Backend + Frontend
```

## Quick Start (Phase 1 — Backend Foundation)

### Local Development with `uv` (Python 3.12+)

```bash
cd backend
uv sync --all-extras
uv run alembic upgrade head
uv run pytest
uv run ruff check src tests
uv run mypy src
```

### Docker Compose (PostgreSQL 16 + Backend)

```bash
cp .env.example .env
docker compose up --build
```

## License

Licensed under the [Apache License 2.0](LICENSE).
