# CloudSentinel

Cloud security posture management (CSPM) and attack-path analysis for AWS.

CloudSentinel inventories AWS resources, checks IAM and network configurations against deterministic rules, builds a resource graph in NetworkX to surface multi-hop attack paths, scores asset and environment risk, and outputs advisory AWS CLI / Terraform remediation snippets.

Track current implementation progress in [docs/development-checklist.md](docs/development-checklist.md).

## Features

- **Demo mode (offline):** Ships with two synthetic AWS snapshots (`vulnerable_enterprise` and `secure_baseline`) so you can run the full analysis pipeline locally without AWS credentials or cloud costs.
- **Read-only AWS mode:** Discovers resources via read-only Boto3 calls / STS `AssumeRole`. Never mutates infrastructure or reads secrets or object data.
- **IAM & network analysis:** Evaluates IAM policies (Allow/Deny precedence, wildcards, privilege-escalation patterns, trust policies) and checks actual internet exposure across public IPs, route tables, internet gateways, and security groups.
- **Attack-path graph:** Keeps structural topology edges separate from exploitable transitions so paths are only flagged when network and authorization conditions hold.
- **Explainable scoring & advisory remediation:** Documents the scoring formula and breaks down every score by factor. Remediation commands are advisory only.

## Repository layout

```text
cloudsentinel/
├── backend/              # Python 3.12+, FastAPI, SQLAlchemy 2.0, Alembic, NetworkX, Boto3
├── frontend/             # React, TypeScript, Vite, Tailwind, React Flow, Recharts (in progress)
├── infra/
│   ├── docker/           # Multi-stage non-root Dockerfiles and Nginx config
│   └── terraform/        # Read-only IAM policy and optional AWS test lab (planned)
├── docs/                 # Architecture notes, scoring docs, progress tracker
└── docker-compose.yml    # PostgreSQL 16 + backend stack
```

## Getting started

### Local setup (`uv`, Python 3.12+)

```bash
cd backend
uv sync --extra dev
uv run alembic upgrade head
uv run pytest
uv run ruff check src tests
uv run mypy src
```

### Docker Compose (PostgreSQL 16 + API)

```bash
cp .env.example .env
docker compose up --build
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
