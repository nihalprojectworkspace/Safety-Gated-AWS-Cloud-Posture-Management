resource "aws_iam_role" "posture_scanner_role" {
  name = "cspm-posture-scanner-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "posture_scanner_logging" {
  role       = aws_iam_role.posture_scanner_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "posture_scanner_can_invoke_remediation_lambdas" {
  name = "posture_scanner_invoke_remediation_lambdas"
  role = aws_iam_role.posture_scanner_role.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = "lambda:InvokeFunction"
      Resource = [
        aws_lambda_function.iam_key_remediation.arn,
        aws_lambda_function.role_trust_remediation.arn,
        aws_lambda_function.secret_policy_remediation.arn
      ]
    }]
  })
}

resource "aws_iam_role" "dashboard_api_role" {
  name = "cspm-dashboard-api-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "dashboard_api_logging" {
  role       = aws_iam_role.dashboard_api_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "dashboard_api_read_permissions" {
  name = "dashboard_api_read_only_permissions"
  role = aws_iam_role.dashboard_api_role.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["dynamodb:Scan", "dynamodb:Query", "dynamodb:GetItem"]
      Resource = [aws_dynamodb_table.remediation_audit_log.arn, aws_dynamodb_table.findings.arn, "${aws_dynamodb_table.findings.arn}/index/*"]
    }]
  })
}

resource "aws_iam_role_policy" "dashboard_login_rate_limit" {
  role = aws_iam_role.dashboard_api_role.name
  policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect    = "Allow", Action = "dynamodb:UpdateItem", Resource = aws_dynamodb_table.findings.arn,
    Condition = { "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["AUTH_RATE#*"] } }
  }] })
}

resource "aws_iam_role" "remediation_roles" {
  for_each = local.remediation_controls
  name     = "cspm-${replace(each.key, "_", "-")}-remediation-role"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole"
  }] })
}

resource "aws_iam_role_policy_attachment" "remediation_logs" {
  for_each   = local.remediation_controls
  role       = aws_iam_role.remediation_roles[each.key].name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "remediation_roles" {
  for_each = local.remediation_controls
  role     = aws_iam_role.remediation_roles[each.key].name
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Action = each.value.read, Resource = "*" },
    { Effect = length(lookup(var.mutation_resource_scopes, each.key, [])) > 0 ? "Allow" : "Deny", Action = each.value.write,
    Resource = length(lookup(var.mutation_resource_scopes, each.key, [])) > 0 ? var.mutation_resource_scopes[each.key] : ["*"] },
    { Effect = "Deny", Action = each.value.write, Resource = concat(var.never_touch_principals, var.approved_exceptions, [data.aws_iam_session_context.deployment.issuer_arn, aws_iam_role.audit_retention_administrator.arn, var.audit_retention_operator_arn, "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/cspm-*-remediation-role", "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/cspm-*-role", "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/*", aws_s3_bucket.audit_immutable.arn, aws_s3_bucket.cloudtrail_logs.arn]) },
    { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Scan"], Resource = aws_dynamodb_table.findings.arn },
    { Effect = "Allow", Action = ["dynamodb:Query"], Resource = ["${aws_dynamodb_table.findings.arn}/index/open-policy", "${aws_dynamodb_table.findings.arn}/index/pending-work"] },
    { Effect = "Allow", Action = ["lambda:InvokeFunction"], Resource = "arn:aws:lambda:us-east-1:${data.aws_caller_identity.current.account_id}:function:cspm-${replace(each.key, "_", "-")}-remediation" },
    { Effect = "Allow", Action = ["sqs:SendMessage"], Resource = aws_sqs_queue.remediation_failures.arn }
  ] })
}

resource "aws_iam_role" "delivery" {
  name = "cspm-audit-delivery-role"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole"
  }] })
}

resource "aws_iam_role_policy_attachment" "delivery_logs" {
  role       = aws_iam_role.delivery.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "delivery" {
  role = aws_iam_role.delivery.name
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Action = ["dynamodb:GetItem", "dynamodb:UpdateItem"], Resource = aws_dynamodb_table.findings.arn },
    { Effect = "Allow", Action = ["dynamodb:Query"], Resource = "${aws_dynamodb_table.findings.arn}/index/pending-work" },
    { Effect = "Allow", Action = ["dynamodb:PutItem"], Resource = aws_dynamodb_table.remediation_audit_log.arn },
    { Effect = "Allow", Action = ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObjectRetention"], Resource = "${aws_s3_bucket.audit_immutable.arn}/episodes/*" },
    { Effect = "Allow", Action = ["sns:Publish"], Resource = aws_sns_topic.alerts.arn }
  ] })
}


# Investigation roles are intentionally separate from protected-resource mutators.
resource "aws_iam_role" "investigation" {
  for_each = toset(["evidence_worker", "evidence_dispatcher", "evidence_recovery"])
  name     = "cspm-${replace(each.key, "_", "-")}-role"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" }
  }] })
}
resource "aws_iam_role_policy_attachment" "investigation_logging" {
  for_each   = aws_iam_role.investigation
  role       = each.value.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}
locals {
  evidence_write_statement = {
    Effect    = "Allow", Action = ["dynamodb:PutItem"], Resource = aws_dynamodb_table.findings.arn,
    Condition = { "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["ASSESSMENT#*", "EVIDENCE_JOB#*", "OUTBOX#evidence#*", "ACTIVITY#*"] } }
  }
  evidence_read_statement = {
    Effect    = "Allow", Action = ["dynamodb:GetItem"], Resource = aws_dynamodb_table.findings.arn,
    Condition = { "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["ASSESSMENT#*"] } }
  }
}
resource "aws_iam_role_policy" "evidence_worker" {
  role = aws_iam_role.investigation["evidence_worker"].name
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    local.evidence_read_statement,
    local.evidence_write_statement,
    { Effect = "Allow", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility", "sqs:SendMessage"], Resource = aws_sqs_queue.evidence.arn },
    { Effect = "Allow", Action = ["cloudtrail:LookupEvents"], Resource = "*" }
  ] })
}
resource "aws_iam_role_policy" "evidence_dispatcher" {
  role = aws_iam_role.investigation["evidence_dispatcher"].name
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    local.evidence_read_statement,
    { Effect = "Allow", Action = ["dynamodb:Query"], Resource = "${aws_dynamodb_table.findings.arn}/index/pending-work" },
    { Effect = "Allow", Action = ["dynamodb:UpdateItem"], Resource = aws_dynamodb_table.findings.arn,
    Condition = { "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["EVIDENCE_JOB#*"] } } },
    { Effect = "Allow", Action = ["sqs:SendMessage"], Resource = aws_sqs_queue.evidence.arn }
  ] })
}
resource "aws_iam_role_policy" "evidence_recovery" {
  role = aws_iam_role.investigation["evidence_recovery"].name
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    local.evidence_read_statement,
    local.evidence_write_statement,
    { Effect = "Allow", Action = ["dynamodb:Query"], Resource = "${aws_dynamodb_table.findings.arn}/index/pending-work" },
    { Effect = "Allow", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility"], Resource = aws_sqs_queue.evidence_dlq.arn }
  ] })
}
