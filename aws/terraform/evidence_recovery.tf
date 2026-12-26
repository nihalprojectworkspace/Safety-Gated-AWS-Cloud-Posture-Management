resource "aws_lambda_function" "evidence_recovery" {
  function_name    = "cspm-evidence-recovery"
  runtime          = "python3.14"
  handler          = "evidence_recovery.evidence_recovery.lambda_handler"
  filename         = data.archive_file.lambda_bundle.output_path
  source_code_hash = data.archive_file.lambda_bundle.output_base64sha256
  role             = aws_iam_role.investigation["evidence_recovery"].arn
  timeout          = 300
  environment { variables = { FINDINGS_TABLE = aws_dynamodb_table.findings.name } }
  depends_on = [aws_iam_role_policy.evidence_recovery]
}
resource "aws_lambda_event_source_mapping" "evidence_recovery" {
  event_source_arn        = aws_sqs_queue.evidence_dlq.arn
  function_name           = aws_lambda_function.evidence_recovery.arn
  batch_size              = 10
  function_response_types = ["ReportBatchItemFailures"]
}
resource "aws_cloudwatch_event_rule" "evidence_watchdog" {
  name                = "cspm-evidence-deadline-watchdog"
  schedule_expression = "rate(1 hour)"
}
resource "aws_cloudwatch_event_target" "evidence_watchdog" {
  rule = aws_cloudwatch_event_rule.evidence_watchdog.name
  arn  = aws_lambda_function.evidence_recovery.arn
}
resource "aws_lambda_permission" "evidence_watchdog" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.evidence_recovery.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.evidence_watchdog.arn
}
resource "aws_cloudwatch_metric_alarm" "investigation_errors" {
  for_each = {
    worker     = aws_lambda_function.evidence_worker.function_name
    dispatcher = aws_lambda_function.evidence_dispatcher.function_name
    recovery   = aws_lambda_function.evidence_recovery.function_name
  }
  alarm_name          = "cspm-${each.key}-errors"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = each.value }
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  period              = 60
  evaluation_periods  = 1
  statistic           = "Sum"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  treat_missing_data  = "notBreaching"
}
