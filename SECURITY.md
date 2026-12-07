# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** on this repository (private vulnerability
reporting). Don't open a public issue for anything exploitable.

Include what you found, how to reproduce it (against your own local instance,
please; never against someone else's deployment), and the impact you expect.
You'll get an acknowledgement within a week.

## Supported versions

Only the latest commit on `main` is supported.

## How the project checks itself

| Layer                  | Tool                                                   | Where                            |
| ---------------------- | ------------------------------------------------------ | -------------------------------- |
| Static analysis (SAST) | CodeQL (`security-extended`): TS/JS, Python, Actions   | `.github/workflows/codeql.yml`   |
| Lint-level security    | `eslint-plugin-security`, `bandit`                     | `.github/workflows/ci.yml`       |
| Dependencies           | `pnpm audit`, `pip-audit`, judged by `vuln-gate`       | `.github/workflows/security.yml` |
| Container images       | Trivy (upstream + our 3 images), judged by `vuln-gate` | `.github/workflows/security.yml` |
| Dockerfile / deploy    | hadolint, policy tests, compose smoke test             | `.github/workflows/ci.yml`       |
| Updates                | Dependabot (npm, pip, Actions, Docker, compose)        | `.github/dependabot.yml`         |
| Own HTTP headers       | `self-audit` (must grade A)                            | `.github/workflows/ci.yml`       |

Accepted risks live in [`security/vuln-exceptions.json`](security/vuln-exceptions.json):
each entry needs a reason and expires within 90 days.
