variable "audit_retention_operator_arn" {
  description = "Explicit human-admin IAM role/user trusted to assume the separate Governance retention administrator. Never a CSPM execution role."
  type        = string
  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:(role|user)/[^*]+$", var.audit_retention_operator_arn)) && !can(regex("(cspm-.*-(remediation-role|role))", var.audit_retention_operator_arn))
    error_message = "Supply an explicit administrator IAM role/user ARN; root, wildcards and CSPM runtime roles are not allowed."
  }
}

resource "aws_iam_role" "audit_retention_administrator" {
  name = "cspm-audit-retention-administrator"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{
    Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = var.audit_retention_operator_arn }
  }] })
}
resource "aws_iam_role_policy" "audit_retention_administrator" {
  role = aws_iam_role.audit_retention_administrator.name
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Allow", Action = ["s3:ListBucketVersions", "s3:GetBucketObjectLockConfiguration"], Resource = aws_s3_bucket.audit_immutable.arn },
    { Effect = "Allow", Action = ["s3:GetObjectRetention", "s3:PutObjectRetention", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention"], Resource = "${aws_s3_bucket.audit_immutable.arn}/episodes/*" }
  ] })
}

# Explicit denial also protects the boundary if a runtime policy is broadened later.
locals {
  retention_runtime_roles = merge(
    { for key, role in aws_iam_role.remediation_roles : "remediation_${key}" => role.name },
    { for key, role in aws_iam_role.investigation : key => role.name },
    { delivery = aws_iam_role.delivery.name, dashboard = aws_iam_role.dashboard_api_role.name,
    scanner = aws_iam_role.posture_scanner_role.name }
  )
}
resource "aws_iam_role_policy" "runtime_retention_boundary" {
  for_each = local.retention_runtime_roles
  role     = each.value
  policy = jsonencode({ Version = "2012-10-17", Statement = [
    { Effect = "Deny", Action = ["s3:BypassGovernanceRetention", "s3:DeleteObject", "s3:DeleteObjectVersion"], Resource = "${aws_s3_bucket.audit_immutable.arn}/*" },
    { Effect = "Deny", Action = "sts:AssumeRole", Resource = aws_iam_role.audit_retention_administrator.arn }
  ] })
}
output "audit_retention_administrator_arn" {
  value = aws_iam_role.audit_retention_administrator.arn
}
