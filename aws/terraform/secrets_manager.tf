locals {
  secret_policy_control = {
    source  = ["aws.secretsmanager"]
    events  = ["PutResourcePolicy", "DeleteResourcePolicy", "CreateSecret", "TagResource", "UntagResource", "DeleteSecret", "RestoreSecret"]
    read    = ["secretsmanager:ListSecrets", "secretsmanager:DescribeSecret", "secretsmanager:GetResourcePolicy", "secretsmanager:ValidateResourcePolicy"]
    write   = ["secretsmanager:PutResourcePolicy", "secretsmanager:DeleteResourcePolicy"]
    targets = ["arn:aws:secretsmanager:us-east-1:${data.aws_caller_identity.current.account_id}:secret:*"]
  }
}

resource "aws_lambda_function" "secret_policy_remediation" {
  function_name    = "cspm-secret-policy-remediation"
  runtime          = "python3.14"
  handler          = "secrets_manager_remediation.secret_policy_remediation.lambda_handler"
  filename         = data.archive_file.lambda_bundle.output_path
  source_code_hash = data.archive_file.lambda_bundle.output_base64sha256
  role             = aws_iam_role.remediation_roles["secret_policy"].arn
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
      POLICY_ID                            = "secret_policy"
      SAFETY_CONFIG                        = local.safety_config
      FINDINGS_TABLE                       = aws_dynamodb_table.findings.name
      SELF_FUNCTION_NAME                   = "cspm-secret-policy-remediation"
    }
  }
  depends_on = [aws_iam_role_policy.remediation_roles]
}

resource "aws_cloudwatch_event_rule" "secret_policy_remediation" {
  state = var.enable_remediation ? "ENABLED" : "DISABLED"
  name  = "cspm-secret-policy-events"
  event_pattern = jsonencode({ source = local.secret_policy_control.source, "detail-type" = ["AWS API Call via CloudTrail"],
  detail = { eventName = local.secret_policy_control.events } })
}

resource "aws_cloudwatch_event_target" "secret_policy_remediation" {
  rule = aws_cloudwatch_event_rule.secret_policy_remediation.name
  arn  = aws_lambda_function.secret_policy_remediation.arn
}

resource "aws_lambda_permission" "secret_policy_remediation" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.secret_policy_remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.secret_policy_remediation.arn
}

