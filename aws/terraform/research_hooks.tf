# Test-only synchronization; ALWAYS false outside isolated research deployment.
variable "research_hooks_enabled" {
  type        = bool
  default     = false
  description = "Enable fixture-scoped E2 synchronization hooks in remediation Lambdas only."
}
variable "research_hook_fixture_arns" {
  type        = list(string)
  default     = []
  description = "Exact tagged research IAM user/role/secret ARNs. No wildcards."
  validation {
    condition = alltrue([for arn in var.research_hook_fixture_arns :
    startswith(arn, "arn:aws:") && !strcontains(arn, "*") && !strcontains(arn, "?")])
    error_message = "Research hook targets must use exact ARNs, never patterns."
  }
}
