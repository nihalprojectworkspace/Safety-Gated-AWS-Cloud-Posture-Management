locals {
  iam_key_control = {
    source  = ["aws.iam"]
    events  = ["CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey", "DeactivateMFADevice", "EnableMFADevice", "DeleteVirtualMFADevice", "TagUser", "UntagUser", "DeleteUser"]
    read    = ["iam:ListUsers", "iam:GetUser", "iam:ListAccessKeys", "iam:ListMFADevices", "iam:ListUserTags", "iam:GetAccessKeyLastUsed"]
    write   = ["iam:UpdateAccessKey"]
    targets = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:user/*"]
  }
}

resource "aws_lambda_function" "iam_key_remediation" {
  function_name    = "cspm-iam-key-remediation"
  runtime          = "python3.14"
  handler          = "iam_remediation.iam_key_remediation.lambda_handler"
  filename         = data.archive_file.lambda_bundle.output_path
  source_code_hash = data.archive_file.lambda_bundle.output_base64sha256
  role             = aws_iam_role.remediation_roles["iam_key"].arn
  timeout          = 180
  memory_size      = 256
  lifecycle {
    precondition {
      condition = !var.research_hooks_enabled || (
        var.enable_remediation && length(var.research_hook_fixture_arns) == 3 &&
        alltrue([for arn in var.research_hook_fixture_arns : contains(var.protected_resources, arn)])
      )
      error_message = "Research hooks require remediation and exactly three explicitly scoped fixture resources."
    }
  }
  dead_letter_config { target_arn = aws_sqs_queue.remediation_failures.arn }
  environment {
    variables = {
      REMEDIATION_ENABLED                  = tostring(var.enable_remediation)
      CSPM_RESEARCH_HOOK_ENABLED           = tostring(var.research_hooks_enabled)
      CSPM_RESEARCH_HOOK_ALLOWED_RESOURCES = jsonencode(var.research_hook_fixture_arns)
      ACCOUNT_ID                           = data.aws_caller_identity.current.account_id
      EVIDENCE_DEADLINE_SECONDS            = tostring(var.evidence_deadline_seconds)
      POLICY_ID                            = "iam_key"
      SAFETY_CONFIG                        = local.safety_config
      FINDINGS_TABLE                       = aws_dynamodb_table.findings.name
      SELF_FUNCTION_NAME                   = "cspm-iam-key-remediation"
    }
  }
  depends_on = [aws_iam_role_policy.remediation_roles]
}

resource "aws_cloudwatch_event_rule" "iam_key_remediation" {
  state = var.enable_remediation ? "ENABLED" : "DISABLED"
  name  = "cspm-iam-key-events"
  event_pattern = jsonencode({ source = local.iam_key_control.source, "detail-type" = ["AWS API Call via CloudTrail"],
  detail = { eventName = local.iam_key_control.events } })
}

resource "aws_cloudwatch_event_target" "iam_key_remediation" {
  rule = aws_cloudwatch_event_rule.iam_key_remediation.name
  arn  = aws_lambda_function.iam_key_remediation.arn
}

resource "aws_lambda_permission" "iam_key_remediation" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.iam_key_remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.iam_key_remediation.arn
}

