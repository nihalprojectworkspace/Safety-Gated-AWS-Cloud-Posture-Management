data "aws_caller_identity" "current" {}
data "aws_iam_session_context" "deployment" {
  arn = data.aws_caller_identity.current.arn
}

resource "aws_dynamodb_table" "remediation_audit_log" {
  name         = "RemediationAuditLog"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "event_id"

  attribute {
    name = "event_id"
    type = "S"
  }
}

resource "aws_s3_bucket" "audit_immutable" {
  bucket        = "cspm-audit-immutable-${data.aws_caller_identity.current.account_id}"
  force_destroy = false
}

resource "aws_s3_bucket_versioning" "audit_immutable" {
  bucket = aws_s3_bucket.audit_immutable.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_sns_topic" "alerts" {
  name = "cspm-alerts"
}

resource "aws_sns_topic_subscription" "email_alert" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_s3_bucket_object_lock_configuration" "audit" {
  bucket = aws_s3_bucket.audit_immutable.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.audit_retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.audit_immutable]
}

resource "aws_s3_bucket_public_access_block" "audit" {
  bucket                  = aws_s3_bucket.audit_immutable.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_lambda_function" "delivery" {
  function_name    = "cspm-audit-delivery"
  runtime          = "python3.14"
  handler          = "audit_and_alert.audit_delivery.lambda_handler"
  filename         = data.archive_file.lambda_bundle.output_path
  source_code_hash = data.archive_file.lambda_bundle.output_base64sha256
  role             = aws_iam_role.delivery.arn
  timeout          = 180
  memory_size      = 256
  environment {
    variables = {
      FINDINGS_TABLE    = aws_dynamodb_table.findings.name
      AUDIT_TABLE_NAME  = aws_dynamodb_table.remediation_audit_log.name
      AUDIT_BUCKET_NAME = aws_s3_bucket.audit_immutable.bucket
      SNS_TOPIC_ARN     = aws_sns_topic.alerts.arn
      RETENTION_DAYS    = tostring(var.audit_retention_days)
    }
  }
  depends_on = [aws_iam_role_policy.delivery, aws_s3_bucket_object_lock_configuration.audit]
}

resource "aws_cloudwatch_event_rule" "delivery" {
  name                = "cspm-audit-delivery"
  schedule_expression = "rate(1 minute)"
}

resource "aws_cloudwatch_event_target" "delivery" {
  rule = aws_cloudwatch_event_rule.delivery.name
  arn  = aws_lambda_function.delivery.arn
}

resource "aws_cloudwatch_event_target" "notification_delivery" {
  rule  = aws_cloudwatch_event_rule.delivery.name
  arn   = aws_lambda_function.delivery.arn
  input = jsonencode({ delivery_kind = "NOTIFICATION" })
}

resource "aws_lambda_permission" "delivery" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.delivery.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.delivery.arn
}

resource "aws_cloudwatch_metric_alarm" "delivery_errors" {
  alarm_name          = "cspm-audit-delivery-errors"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.delivery.function_name }
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  period              = 60
  evaluation_periods  = 1
  statistic           = "Sum"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  treat_missing_data  = "notBreaching"
}
