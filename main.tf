# Cloudflare edge hardening as code. Works on a free Cloudflare account + any test domain.
#   export CLOUDFLARE_API_TOKEN=...   (scopes: Zone WAF Edit, Zone Settings Edit)
#   terraform init && terraform plan -var zone_id=...
# Rollout pattern: set action_mode = "log" first, review in Security Events / Datadog,
# then switch to "block".

terraform {
  required_version = ">= 1.5"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.40"
    }
  }
}

provider "cloudflare" {}

variable "zone_id" { type = string }

variable "action_mode" {
  description = "log (observe) or block (enforce)"
  type        = string
  default     = "log"
  validation {
    condition     = contains(["log", "block"], var.action_mode)
    error_message = "action_mode must be log or block."
  }
}

variable "allowed_ips" {
  description = "Office / CI / Tailscale exit IPs that should skip bot rules"
  type        = list(string)
  default     = []
}

locals {
  probe_paths = [".env", ".git/", ".aws/", ".ssh/", "wp-login.php", "phpmyadmin", ".bak", ".sql"]
  probe_expr  = join(" or ", [for p in local.probe_paths : "http.request.uri.path contains \"${p}\""])
  scanner_uas = ["sqlmap", "nikto", "nuclei", "masscan", "zgrab", "gobuster", "ffuf", "wpscan"]
  ua_expr     = join(" or ", [for u in local.scanner_uas : "lower(http.user_agent) contains \"${u}\""])
  allow_expr  = length(var.allowed_ips) > 0 ? "not ip.src in {${join(" ", var.allowed_ips)}}" : "true"
}

# --- Custom WAF rules (phase: http_request_firewall_custom) ---
resource "cloudflare_ruleset" "edge_custom" {
  zone_id     = var.zone_id
  name        = "edge-hardening-custom"
  description = "Block probing and scanners; challenge unverified automation on sensitive paths"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  rules {
    description = "Block sensitive file / credential probing"
    expression  = "(${local.probe_expr})"
    action      = var.action_mode
    enabled     = true
  }

  rules {
    description = "Block known scanner user agents"
    expression  = "(${local.ua_expr}) and ${local.allow_expr}"
    action      = var.action_mode
    enabled     = true
  }

  rules {
    description = "Challenge non-verified bots on login and API auth"
    expression  = "(starts_with(http.request.uri.path, \"/login\") or starts_with(http.request.uri.path, \"/api/auth\")) and not cf.client.bot and ${local.allow_expr}"
    action      = var.action_mode == "block" ? "managed_challenge" : "log"
    enabled     = true
  }
}

# --- Managed WAF (Cloudflare Managed Ruleset; full OWASP set needs Pro+) ---
resource "cloudflare_ruleset" "managed_waf" {
  zone_id = var.zone_id
  name    = "managed-waf"
  kind    = "zone"
  phase   = "http_request_firewall_managed"

  rules {
    description = "Cloudflare Managed Ruleset"
    expression  = "true"
    action      = "execute"
    action_parameters {
      id = "efb7b8c949ac4650a09736fc376e9aee"
    }
    enabled = true
  }
}

# --- Rate limiting on credential endpoints (phase: http_ratelimit) ---
resource "cloudflare_ruleset" "rate_limit" {
  zone_id = var.zone_id
  name    = "auth-rate-limit"
  kind    = "zone"
  phase   = "http_ratelimit"

  rules {
    description = "Throttle credential stuffing on login"
    expression  = "(http.request.uri.path eq \"/login\" and http.request.method eq \"POST\")"
    action      = "block"
    ratelimit {
      characteristics     = ["cf.colo.id", "ip.src"]
      period              = 10
      requests_per_period = 5
      mitigation_timeout  = 10
    }
    enabled = true
  }
}
