# Cloudflare Edge Hardening with Terraform

[![terraform](https://github.com/mail2ramya17/cloudflare-edge-hardening-terraform/actions/workflows/terraform.yml/badge.svg)](https://github.com/mail2ramya17/cloudflare-edge-hardening-terraform/actions/workflows/terraform.yml)

This repo holds WAF and bot-mitigation rules, defined as code, to stop **automated scanners, sensitive-file probing and credential stuffing** at the Cloudflare edge without breaking legitimate customer traffic.

## What it deploys

| Ruleset | Phase | Purpose |
|---|---|---|
| `edge-hardening-custom` | `http_request_firewall_custom` | Blocks `.env`, `.git/`, `.aws/`, `.ssh/`, backup and SQL dump probes. Blocks known scanner user agents (sqlmap, nikto, nuclei, masscan, zgrab, gobuster, ffuf, wpscan). Challenges non-verified bots on `/login` and `/api/auth` |
| `managed-waf` | `http_request_firewall_managed` | Cloudflare Managed Ruleset |
| `auth-rate-limit` | `http_ratelimit` | Login brute force / credential stuffing: 5 POSTs per 10s per IP |

The rule expressions are **generated from lists** in `locals`, so adding a probe path or scanner signature is a one-line PR:
```hcl
probe_paths = [".env", ".git/", ".aws/", ".ssh/", "wp-login.php", "phpmyadmin", ".bak", ".sql"]
scanner_uas = ["sqlmap", "nikto", "nuclei", "masscan", "zgrab", "gobuster", "ffuf", "wpscan"]
```
which renders to:
```
http.request.uri.path contains ".env" or http.request.uri.path contains ".git/" or …
lower(http.user_agent) contains "sqlmap" or lower(http.user_agent) contains "nikto" or …
```

## Safe rollout: log → challenge → block

```mermaid
flowchart LR
    A[PR with rule change] --> B[terraform plan in CI<br/>reviewed diff]
    B --> C[apply action_mode=log]
    C --> D[Review Security Events /<br/>Datadog via Logpush<br/>false-positive check]
    D --> E[apply action_mode=block]
    E --> F[Monitor 4xx rate on<br/>legitimate traffic]
```

- `action_mode = "log"` (the default) observes without impact. `"block"` enforces, and the bot rule moves to `managed_challenge`.
- `allowed_ips` exempts CI, monitoring, partners and VPN/ZTNA exit IPs from the bot rules.
- All changes go through Terraform, so the dashboard never drifts from what's reviewed in code.

## Usage
```bash
export CLOUDFLARE_API_TOKEN=...   # scopes: Zone WAF Edit, Zone Settings Edit, Zone Read
terraform init
terraform plan  -var zone_id=<ZONE_ID>                       # log mode
terraform apply -var zone_id=<ZONE_ID>
terraform apply -var zone_id=<ZONE_ID> -var action_mode=block
```
Then test against your domain:
```bash
bash local-test/simulate_scanners.sh https://your-test-domain.com
```

## Local testing without a Cloudflare account
`local-test/modsecurity-equivalent.conf` mirrors these rules for ModSecurity + OWASP CRS. It is validated in [ai-platform-security-lab](https://github.com/mail2ramya17/ai-platform-security-lab), where probes and scanners get **403** and legitimate requests still get **200**, first in `DetectionOnly` mode and then in `On` mode.

## Known limits and next steps
- User-agent matching only stops unsophisticated scanners, because the header is easy to fake. Treat it as a quick win, not the main defense.
- `contains` matching can produce false positives (for example `/docs/.environment`), which is why rules start in log mode. Tighten with `ends_with`, exact paths or Cloudflare Lists.
- Next layers: Bot Management bot scores (Enterprise) or Super Bot Fight Mode (Pro/Business), Logpush to a SIEM, and mTLS / API Shield for machine clients.

---
**Ramya Kanderi**, Senior Application Security & DevSecOps Engineer · [LinkedIn](https://linkedin.com/in/ramya-kanderi)
