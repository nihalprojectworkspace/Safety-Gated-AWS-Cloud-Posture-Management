variable "evidence_regions" {
  description = "Regions queried for management events, including global IAM/STS history locations. Same account only."
  type        = list(string)
  default     = ["us-east-1"]
  validation {
    condition     = length(var.evidence_regions) > 0 && alltrue([for r in var.evidence_regions : can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", r))])
    error_message = "Supply valid AWS Regions."
  }
}
variable "evidence_lookback_days" {
  type    = number
  default = 7
  validation {
    condition     = var.evidence_lookback_days >= 1 && var.evidence_lookback_days <= 90
    error_message = "LookupEvents history must be bounded to 1–90 days."
  }
}
variable "evidence_deadline_seconds" {
  type    = number
  default = 7200
  validation {
    condition     = var.evidence_deadline_seconds >= 1800 && var.evidence_deadline_seconds <= 86400
    error_message = "Use a deadline of 1800–86400 seconds."
  }
}
variable "evidence_analysis_attempts" {
  type    = number
  default = 3
  validation {
    condition     = var.evidence_analysis_attempts >= 1 && var.evidence_analysis_attempts <= 10
    error_message = "Use 1–10 business analysis attempts."
  }
}
variable "research_unknown_start_recheck" {
  description = "Enable one bounded additional historical lookup when a closed-window investigation initially has UNKNOWN_START."
  type        = bool
  default     = false
}
locals {
  evidence_config = jsonencode({
    account_id                     = data.aws_caller_identity.current.account_id
    regions                        = var.evidence_regions
    lookback_days                  = var.evidence_lookback_days
    analysis_attempts              = var.evidence_analysis_attempts
    page_budget                    = 60
    sample_limit                   = 1000
    delivery_wait_seconds          = 600
    trusted_principals             = var.trusted_principals
    research_unknown_start_recheck = var.research_unknown_start_recheck
  })
}
resource "aws_sqs_queue" "evidence_dlq" {
  name                       = "cspm-evidence-dlq"
  message_retention_seconds  = 1209600
  visibility_timeout_seconds = 1800
  sqs_managed_sse_enabled    = true
}
resource "aws_sqs_queue" "evidence" {
  name                       = "cspm-evidence"
  message_retention_seconds  = 345600
  visibility_timeout_seconds = 1800 # At least 6 x 300-second worker timeout.
  sqs_managed_sse_enabled    = true
  redrive_policy             = jsonencode({ deadLetterTargetArn = aws_sqs_queue.evidence_dlq.arn, maxReceiveCount = 5 })
}
resource "aws_sqs_queue_redrive_allow_policy" "evidence" {
  queue_url            = aws_sqs_queue.evidence_dlq.id
  redrive_allow_policy = jsonencode({ redrivePermission = "byQueue", sourceQueueArns = [aws_sqs_queue.evidence.arn] })
}
resource "aws_cloudwatch_metric_alarm" "evidence_dlq" {
  alarm_name          = "cspm-evidence-failed-work"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.evidence_dlq.name }
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  period              = 60
  evaluation_periods  = 1
  statistic           = "Maximum"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  treat_missing_data  = "notBreaching"
}
