resource "aws_lambda_function" "dashboard_api" {
  depends_on       = [aws_iam_role_policy.dashboard_login_rate_limit]
  function_name    = "cspm-dashboard-api"
  runtime          = "python3.14"
  handler          = "log_fetch.lambda_handler"
  architectures    = ["x86_64"]
  filename         = "${path.module}/../lambda_functions/dashboard_api/dashboard_api.zip"
  source_code_hash = filebase64sha256("${path.module}/../lambda_functions/dashboard_api/dashboard_api.zip")
  role             = aws_iam_role.dashboard_api_role.arn
  timeout          = 30
  memory_size      = 256
  environment {
    variables = {
      AUDIT_TABLE_NAME   = aws_dynamodb_table.remediation_audit_log.name
      FINDINGS_TABLE     = aws_dynamodb_table.findings.name
      API_SIGNING_SECRET = random_password.api_secret.result
    }
  }
}

# AWS permits the request; the handler enforces signed Worker requests.
resource "aws_lambda_function_url" "dashboard_api_url" {
  function_name      = aws_lambda_function.dashboard_api.function_name
  authorization_type = "NONE"

}

resource "aws_lambda_permission" "dashboard_url_public" {
  statement_id           = "AllowDashboardUrlTransport"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.dashboard_api.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "dashboard_url_invoke" {
  statement_id             = "AllowDashboardInvocationViaUrl"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.dashboard_api.function_name
  principal                = "*"
  invoked_via_function_url = true
}

output "dashboard_api_url" {
  value = aws_lambda_function_url.dashboard_api_url.function_url
}
