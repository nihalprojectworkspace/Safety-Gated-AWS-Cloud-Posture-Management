locals {
  decision_recovery_functions = {
    iam_key       = aws_lambda_function.iam_key_remediation
    role_trust    = aws_lambda_function.role_trust_remediation
    secret_policy = aws_lambda_function.secret_policy_remediation
  }
}

resource "aws_cloudwatch_event_rule" "decision_recovery" {
  name                = "cspm-decision-recovery"
  schedule_expression = "rate(5 minutes)"
  state               = var.enable_remediation ? "ENABLED" : "DISABLED"
}
resource "aws_cloudwatch_event_target" "decision_recovery" {
  for_each = local.decision_recovery_functions
  rule     = aws_cloudwatch_event_rule.decision_recovery.name
  arn      = each.value.arn
  input    = jsonencode({ recover_decisions = true })
}
resource "aws_lambda_permission" "decision_recovery" {
  for_each      = local.decision_recovery_functions
  action        = "lambda:InvokeFunction"
  function_name = each.value.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.decision_recovery.arn
}
