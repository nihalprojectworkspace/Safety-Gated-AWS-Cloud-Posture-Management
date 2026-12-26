variable "protected_resources" {
  description = "Explicit ARN patterns for IAM users, IAM roles, and Secrets Manager secrets. Empty scope prevents mutation."
  type        = list(string)
  default     = []
}

variable "never_touch_principals" {
  description = "Required deployer and break-glass IAM user/role ARN patterns. Runtime CSPM roles are added automatically."
  type        = list(string)
  validation {
    condition     = length(var.never_touch_principals) > 0
    error_message = "Explicitly protect your deployer and break-glass identities before enabling remediation."
  }
}

variable "approved_exceptions" {
  type    = list(string)
  default = []
}

variable "approved_secret_policy_deletions" {
  description = "Exact secret ARNs explicitly approved for deleting a policy when no statements remain after correction."
  type        = list(string)
  default     = []
}

variable "trusted_principals" {
  description = "Exact approved principals by AWS, Service and Federated type. No implicit account-wide trust."
  type        = object({ AWS = list(string), Service = list(string), Federated = list(string) })
  default     = { AWS = [], Service = [], Federated = [] }
}


variable "used_key_policy" {
  type    = string
  default = "review"
  validation {
    condition     = contains(["review", "repair"], var.used_key_policy)
    error_message = "Use review or repair."
  }
}

variable "audit_retention_days" {
  type    = number
  default = 30
  validation {
    condition     = var.audit_retention_days >= 1 && floor(var.audit_retention_days) == var.audit_retention_days
    error_message = "Retention must be a positive whole number of days."
  }
}

locals {
  remediation_controls = {
    iam_key       = local.iam_key_control
    role_trust    = local.role_trust_control
    secret_policy = local.secret_policy_control
  }
  safety_config = jsonencode({
    protected_resources = var.protected_resources
    never_touch = concat(var.never_touch_principals, [
      data.aws_iam_session_context.deployment.issuer_arn,
      aws_iam_role.audit_retention_administrator.arn,
      var.audit_retention_operator_arn,
      "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/cspm-*-remediation-role",
      "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/cspm-*-role",
      "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/*",
      aws_s3_bucket.audit_immutable.arn, aws_s3_bucket.cloudtrail_logs.arn
    ])
    exceptions                       = var.approved_exceptions
    approved_secret_policy_deletions = var.approved_secret_policy_deletions
    trusted_principals               = var.trusted_principals
    used_key_policy                  = var.used_key_policy
  })
}

resource "aws_dynamodb_table" "findings" {
  name         = "CspmFindings"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "record_id"
  attribute {
    name = "record_id"
    type = "S"
  }
  attribute {
    name = "pending_status"
    type = "S"
  }
  attribute {
    name = "due_at"
    type = "N"
  }
  global_secondary_index {
    name            = "pending-work"
    hash_key        = "pending_status"
    range_key       = "due_at"
    projection_type = "ALL"
  }
  attribute {
    name = "policy_state"
    type = "S"
  }
  attribute {
    name = "episode_id"
    type = "S"
  }
  attribute {
    name = "listing_partition"
    type = "S"
  }
  attribute {
    name = "listing_sort"
    type = "S"
  }
  global_secondary_index {
    name            = "open-policy"
    hash_key        = "policy_state"
    range_key       = "record_id"
    projection_type = "ALL"
  }
  global_secondary_index {
    name            = "episode-records"
    hash_key        = "episode_id"
    range_key       = "record_id"
    projection_type = "ALL"
  }
  global_secondary_index {
    name            = "findings-list"
    hash_key        = "listing_partition"
    range_key       = "listing_sort"
    projection_type = "ALL"
  }
  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
  point_in_time_recovery { enabled = true }
}

resource "aws_sqs_queue" "remediation_failures" {
  name                      = "cspm-remediation-failures"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_cloudwatch_metric_alarm" "failures" {
  alarm_name          = "cspm-remediation-dead-letter-work"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.remediation_failures.name }
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  period              = 60
  evaluation_periods  = 1
  statistic           = "Maximum"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  treat_missing_data  = "notBreaching"
}

data "archive_file" "lambda_bundle" {
  type        = "zip"
  output_path = "${path.module}/lambda_bundle.zip"
  dynamic "source" {
    for_each = { for p in fileset("${path.module}/../lambda_functions", "**/*.py") : p => p if contains(local.runtime_packages, split("/", p)[0]) && !endswith(p, "build_package.py") }
    content {
      content  = file("${path.module}/../lambda_functions/${source.value}")
      filename = source.value
    }
  }
}

locals {
  runtime_packages = ["cspm_common", "evidence_common", "iam_remediation", "role_trust_remediation", "secrets_manager_remediation", "iam_investigation", "role_trust_investigation", "secrets_manager_investigation", "evidence_worker", "evidence_dispatcher", "evidence_recovery", "posture_scanner", "audit_and_alert"]
}
variable "mutation_resource_scopes" {
  description = "Explicit enforceable ARN scopes for iam_key (users), role_trust (roles), and secret_policy (secrets). Empty grants no mutations."
  type        = map(list(string))
  default     = {}
  validation {
    condition     = alltrue(flatten([for scopes in values(var.mutation_resource_scopes) : [for arn in scopes : startswith(arn, "arn:aws:")]]))
    error_message = "Mutation scopes must be explicit AWS ARN patterns, never a bare wildcard."
  }
}
