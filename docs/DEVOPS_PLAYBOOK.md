# Victor DevOps Playbook

This project is built using a structured 7-layer AI-assisted DevOps workflow where **you** make architectural, design, and risk decisions, and **AI** executes implementation, testing, and documentation inside strict automated guardrails.

## The 7 Layers

1. **Product Spec & ADRs** (`docs/SPEC.md`, `docs/adr/`): Define scope, non-goals, and architectural decisions before coding.
2. **Repo & Secrets Hygiene** (`.gitignore`, workspace `.gitignore` created by `victor init`, `victor.example.yaml` template): Separate code/templates from environment-specific secrets and live host keys.
3. **Shift-Left Local Quality Gates** (`ruff`, `mypy`, `pre-commit`): Catch formatting, lint, and type errors before code is committed.
4. **Testing Pyramid** (`tests/unit/`, `tests/integration/`):
   - *Unit tests:* Fast, deterministic tests for parsers, IP/subnet math, YAML validation, and mocked SSH.
   - *Integration tests:* Dockerized `bind9` and `isc-dhcp-server` validating real generated configs (`named-checkconf`, `named-checkzone`, `dhcpd -t`).
5. **Vertical Slice Delivery:** Every feature slice ships together with its unit tests, type annotations, and documentation updates.
6. **CI/CD Automation** (`.github/workflows/ci.yml`): Every push/PR runs lint, typecheck, unit tests, and container validation.
7. **Observability & Runbooks:** Clear Rich output, unified diffs, `--dry-run` preview flags (`discover`, `deploy`), and documented rollback procedures.
