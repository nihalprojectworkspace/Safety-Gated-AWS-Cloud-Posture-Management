

resource "aws_lambda_function" "posture_scanner" {
  function_name    = "cspm-posture-scanner"
  runtime          = "python3.14"
  handler          = "posture_scanner.scanner.lambda_handler"
  filename         = data.archive_file.lambda_bundle.output_path
  source_code_hash = data.archive_file.lambda_bundle.output_base64sha256
  role             = aws_iam_role.posture_scanner_role.arn
  timeout          = 120
  memory_size      = 256

  environment {
    variables = {
      ADAPTER_FUNCTIONS = jsonencode([aws_lambda_function.iam_key_remediation.function_name, aws_lambda_function.role_trust_remediation.function_name, aws_lambda_function.secret_policy_remediation.function_name])
    }
  }
}

resource "aws_cloudwatch_event_rule" "periodic_posture_scan" {
  name                = "cspm-periodic-posture-scan"
  schedule_expression = "rate(6 hours)"
  state               = var.enable_remediation ? "ENABLED" : "DISABLED"
}

resource "aws_cloudwatch_event_target" "posture_scanner_target" {
  rule      = aws_cloudwatch_event_rule.periodic_posture_scan.name
  target_id = "posture-scanner-lambda"
  arn       = aws_lambda_function.posture_scanner.arn
}

resource "aws_lambda_permission" "allow_event_bridge_posture_scanner" {
  statement_id  = "AllowEventBridgeInvokePostureScanner"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.posture_scanner.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.periodic_posture_scan.arn
}

