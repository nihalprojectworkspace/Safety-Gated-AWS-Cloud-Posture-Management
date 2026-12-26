locals {
  role_trust_control = {
    source  = ["aws.iam"]
    events  = ["CreateRole", "UpdateAssumeRolePolicy", "TagRole", "UntagRole", "DeleteRole"]
    read    = ["iam:ListRoles", "iam:GetRole", "iam:ListRoleTags"]
    write   = ["iam:UpdateAssumeRolePolicy"]
    targets = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/*"]
  }
}

resource "aws_lambda_function" "role_trust_remediation" {
  function_name    = "cspm-role-trust-remediation"
  runtime          = "python3.14"
  handler          = "role_trust_remediation.role_trust_remediation.lambda_handler"
  filename         = data.archive_file.lambda_bundle.output_path
  source_code_hash = data.archive_file.lambda_bundle.output_base64sha256
  role             = aws_iam_role.remediation_roles["role_trust"].arn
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
      POLICY_ID                            = "role_trust"
      SAFETY_CONFIG                        = local.safety_config
      FINDINGS_TABLE                       = aws_dynamodb_table.findings.name
      SELF_FUNCTION_NAME                   = "cspm-role-trust-remediation"
    }
  }
  depends_on = [aws_iam_role_policy.remediation_roles]
}

resource "aws_cloudwatch_event_rule" "role_trust_remediation" {
  state = var.enable_remediation ? "ENABLED" : "DISABLED"
  name  = "cspm-role-trust-events"
  event_pattern = jsonencode({ source = local.role_trust_control.source, "detail-type" = ["AWS API Call via CloudTrail"],
  detail = { eventName = local.role_trust_control.events } })
}

resource "aws_cloudwatch_event_target" "role_trust_remediation" {
  rule = aws_cloudwatch_event_rule.role_trust_remediation.name
  arn  = aws_lambda_function.role_trust_remediation.arn
}

resource "aws_lambda_permission" "role_trust_remediation" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.role_trust_remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.role_trust_remediation.arn
}

