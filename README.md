[Prezentacja (PDF)](prezentacja.pdf) · [Raport z testu penetracyjnego (PDF)](raport-pentest.pdf)

# Forum — secure web application lab project

A small forum built for the course *Bezpieczeństwo aplikacji webowych*. Users register, log in
(optionally with a second factor), write posts and comments, and edit or delete their own content.
A moderator can delete anyone's content. The app is deployed to Google Cloud behind Cloudflare
and secured on every layer: code, configuration, infrastructure and CI/CD.

## Architecture

```mermaid
flowchart TD
  U[User browser] -->|HTTPS| CF[Cloudflare: DNS, CDN, TLS]
  CF -->|HTTPS + secret header| LB[GCP HTTPS load balancer]
  LB --> CA[Cloud Armor: WAF rules, Cloudflare-only allow list, default deny]
  CA -->|staging.domain| RS[Cloud Run: staging]
  CA -->|domain| RP[Cloud Run: production]
  RS --> DBS[(Cloud SQL PostgreSQL staging: private IP, TLS)]
  RP --> DBP[(Cloud SQL PostgreSQL production: private IP, TLS)]
  RS --> SM[Secret Manager]
  RP --> SM
  RS --> LOG[Cloud Logging]
  RP --> LOG
  LOG --> AL[Alert on failed logins]
  GH[GitHub Actions] -->|Workload Identity Federation, no stored keys| GCP[Terraform apply and deploy]
```

- **Cloudflare** is the CDN and the public entry point.
- **The load balancer with Cloud Armor** is the only way to reach the app. Cloud Armor runs the
  WAF rules, then lets through only requests that come from our Cloudflare zone.
- **Cloud Run** runs the container (non-root). It accepts traffic only from the load balancer.
- **Cloud SQL** has no public address. The app connects over the private network with TLS,
  using an account that can only read and write rows.
- **Staging and production** are two Cloud Run services and two databases; they share the load
  balancer, and each has its own database instance.

## Technology

| Part | Choice |
|------|--------|
| Application | Python 3.13, Flask, server-rendered templates, no client-side JavaScript |
| Database | PostgreSQL 17, plain parameterized SQL (psycopg 3), no ORM |
| Security libraries | argon2-cffi (passwords), Flask-WTF (CSRF), pyotp (TOTP), cryptography (secret encryption), segno (QR code) |
| Infrastructure | Terraform: Google Cloud (Cloud Run, Cloud SQL, load balancer, Cloud Armor, Secret Manager, Certificate Manager, Logging); Cloudflare DNS managed by hand. The Terraform lives in the [infrastructure repository](https://github.com/wexuu/infra-websec) |
| CI/CD | GitHub Actions: ruff, pytest, Semgrep, pip-audit, gitleaks, Trivy, OWASP ZAP |

## Repository layout

| Path | Content |
|------|---------|
| `app/` | The Flask application (routes, sessions, lockout, 2FA, templates, schema, admin commands) |
| `tests/` | Automated tests, most of them security tests |
| `.github/workflows/` | Pull-request checks, release to staging, release to production |

The Terraform and the infrastructure pipelines (apply, destroy, security scans) are in the
separate repository [wexuu/infra-websec](https://github.com/wexuu/infra-websec).

## Pipeline

- **Every pull request (into `staging` or `main`):** lint, tests, SAST (Semgrep), dependency audit
  (pip-audit), secret scan (gitleaks), container build and image scan (Trivy), a check that pull
  requests into `main` come from `staging`, and a comment with the results.
- **Merge to `staging`:** build and scan the image → push → database migration → deploy to
  staging → ZAP scan as a gate.
- **Merge to `main` (through a pull request from `staging`):** manual approval → build a new
  image (it does not reuse the staging image) → scan → push → production database migration →
  deploy to production.
- **Infrastructure changes and the destroy workflow** are in the
  [infrastructure repository](https://github.com/wexuu/infra-websec).

## Division of work

- Jakub Dziwoki, Stanislaw Trojanowski: Reviewed the application and its source code, including its functionality, implementation and security mechanisms.
- Jakub Wysocki: Reviewed the cloud deployment and infrastructure, including the configuration and deployment process.

## Use of AI

Most of this repository was written by AI agents under the team's direction and review.
Details, including the mistakes that were caught: [ai-usage.md](ai-usage.md).

## Local development

You need Python 3.13 and Docker with Docker Compose.

### Run the app with a database

```bash
cp .env.example .env        # local-only placeholder values; .env is git-ignored
docker compose up --build   # app on http://localhost:8080, health check at /healthz
docker compose down         # stop (add -v to also delete the database data)
```

`docker compose up` starts three services, like the cloud setup:

- `db`: PostgreSQL 17 (host port 55432, bound to 127.0.0.1 only).
- `migrate`: runs `python -m app.manage migrate` once as the schema owner. It applies
  `app/schema.sql` and creates the least-privilege role `APP_DB_USER`. Safe to run again.
- `app`: the web app, logged in as `APP_DB_USER` (it can read and write rows, nothing else).

Make a user a moderator (there are no default accounts):

```bash
docker compose run --rm migrate python -m app.manage grant-moderator <username>
```

If a user lost both the phone and the recovery codes, turn their two-factor
authentication off (check who they are first, outside the app):

```bash
docker compose run --rm migrate python -m app.manage reset-2fa <username>
```

The session and CSRF cookies are `Secure` cookies with the `__Host-` prefix. curl sends them to
plain `http://127.0.0.1` (tested). Current Chrome and Firefox treat `http://localhost` as a secure
context and should accept them too; this was not tested here. On any other plain-HTTP host name
they are dropped, so logging in does not work there.

### Set up Python tools

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
```

### Test

```bash
pytest
```

Tests that need PostgreSQL are skipped unless `TEST_DATABASE_URL` is set to the **owner**
connection. They create and use a separate database `forum_test`; your local data is not touched.

```bash
docker compose up -d db
TEST_DATABASE_URL=postgresql://forum:localdevownerpassword@127.0.0.1:55432/forum pytest
```

(Use the values from your `.env`.)

### Lint

```bash
ruff check .
ruff format --check .
```

