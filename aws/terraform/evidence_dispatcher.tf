resource "aws_lambda_function" "evidence_dispatcher" {
  function_name    = "cspm-evidence-dispatcher"
  runtime          = "python3.14"
  handler          = "evidence_dispatcher.evidence_dispatch.lambda_handler"
  filename         = data.archive_file.lambda_bundle.output_path
  source_code_hash = data.archive_file.lambda_bundle.output_base64sha256
  role             = aws_iam_role.investigation["evidence_dispatcher"].arn
  timeout          = 120
  environment {
    variables = {
      FINDINGS_TABLE     = aws_dynamodb_table.findings.name
      EVIDENCE_QUEUE_URL = aws_sqs_queue.evidence.url
    }
  }
  depends_on = [aws_iam_role_policy.evidence_dispatcher]
}
resource "aws_cloudwatch_event_rule" "evidence_dispatcher" {
  name                = "cspm-evidence-dispatch-schedule"
  schedule_expression = "rate(1 minute)"
}
resource "aws_cloudwatch_event_target" "evidence_dispatcher" {
  rule = aws_cloudwatch_event_rule.evidence_dispatcher.name
  arn  = aws_lambda_function.evidence_dispatcher.arn
}
resource "aws_lambda_permission" "evidence_dispatcher" {
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.evidence_dispatcher.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.evidence_dispatcher.arn
}
