variable "cloudflare_account_id" {
  type = string
  validation {
    condition     = can(regex("^[a-f0-9]{32}$", var.cloudflare_account_id))
    error_message = "Enter the 32-character Cloudflare account ID."
  }
}
variable "workers_subdomain" {
  type        = string
  description = "Your existing account's workers.dev subdomain, without .workers.dev"
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]*$", var.workers_subdomain))
    error_message = "Enter only the workers.dev account subdomain."
  }
}
variable "alert_email" {
  type        = string
  description = "SNS remediation notification email; confirm its subscription after deployment"
}
variable "worker_name" {
  type = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,62}$", var.worker_name))
    error_message = "Use a lowercase Worker name starting with a letter."
  }
}
variable "dashboard_username" {
  type = string
  validation {
    condition     = length(var.dashboard_username) > 0 && length(var.dashboard_username) <= 100
    error_message = "Use a username of 1 to 100 characters."
  }
}
variable "dashboard_password_verifier" {
  type        = string
  sensitive   = true
  description = "Salted PBKDF2 verifier from scripts/provision_dashboard.py; never a plaintext password."
  validation {
    condition     = can(regex("^pbkdf2_sha256\\$100000\\$[A-Za-z0-9_-]{43}\\$[A-Za-z0-9_-]{43}$", var.dashboard_password_verifier))
    error_message = "Provision a salted PBKDF2-SHA256 verifier offline."
  }
}
locals {
  dashboard_host = "${var.worker_name}.${var.workers_subdomain}.workers.dev"
}
resource "random_password" "session_secret" {
  length  = 64
  special = false
}
resource "random_password" "api_secret" {
  length  = 64
  special = false
}
resource "cloudflare_workers_script" "dashboard" {
  account_id         = var.cloudflare_account_id
  script_name        = var.worker_name
  content_file       = "${path.module}/../../cloudflare/worker.js"
  content_sha256     = filesha256("${path.module}/../../cloudflare/worker.js")
  main_module        = "worker.js"
  compatibility_date = "2026-10-11"
  bindings = [
    { name = "DASHBOARD_USERNAME", type = "plain_text", text = var.dashboard_username },
    { name = "PASSWORD_VERIFIER", type = "secret_text", text = var.dashboard_password_verifier },
    { name = "AUTH_VERSION", type = "plain_text", text = sha256(var.dashboard_password_verifier) },
    { name = "SESSION_SECRET", type = "secret_text", text = random_password.session_secret.result },
    { name = "API_SIGNING_SECRET", type = "secret_text", text = random_password.api_secret.result },
    { name = "AWS_API_URL", type = "plain_text", text = aws_lambda_function_url.dashboard_api_url.function_url }
  ]
}
resource "cloudflare_workers_script_subdomain" "dashboard" {
  account_id       = var.cloudflare_account_id
  script_name      = cloudflare_workers_script.dashboard.script_name
  enabled          = true
  previews_enabled = false
}
output "dashboard_url" {
  value      = "https://${local.dashboard_host}"
  depends_on = [cloudflare_workers_script_subdomain.dashboard]
}

variable "cloudflare_api_token" {
  type      = string
  sensitive = true
}
