resource "aws_lambda_function" "evidence_worker" {
  function_name    = "cspm-evidence-worker"
  runtime          = "python3.14"
  handler          = "evidence_worker.evidence_worker.lambda_handler"
  filename         = data.archive_file.lambda_bundle.output_path
  source_code_hash = data.archive_file.lambda_bundle.output_base64sha256
  role             = aws_iam_role.investigation["evidence_worker"].arn
  timeout          = 300
  memory_size      = 512
  environment {
    variables = {
      FINDINGS_TABLE     = aws_dynamodb_table.findings.name
      EVIDENCE_QUEUE_URL = aws_sqs_queue.evidence.url
      EVIDENCE_CONFIG    = local.evidence_config
    }
  }
  depends_on = [aws_iam_role_policy.evidence_worker]
}

resource "aws_lambda_event_source_mapping" "evidence_worker" {
  event_source_arn        = aws_sqs_queue.evidence.arn
  function_name           = aws_lambda_function.evidence_worker.arn
  batch_size              = 1
  function_response_types = ["ReportBatchItemFailures"]

  scaling_config {
    maximum_concurrency = 2
  }
}