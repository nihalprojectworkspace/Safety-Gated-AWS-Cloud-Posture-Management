#!/usr/bin/env bash
# ==============================================================================
# CSPM Infrastructure Teardown & Verification Script
# Works in Git Bash (Windows) and Linux bash terminal.
# ==============================================================================
set -euo pipefail

# ANSI color codes for friendly terminal output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

# Determine script directories
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$SCRIPT_DIR"
TF_DIR="$ROOT_DIR/aws/terraform"

echo -e "${RED}=======================================================${NC}"
echo -e "${BOLD}${RED}     CSPM Infrastructure Teardown & Purge${NC}"
echo -e "${RED}=======================================================${NC}"
echo ""

# ------------------------------------------------------------------------------
# 1. Prerequisites & AWS Identity Check
# ------------------------------------------------------------------------------
echo -e "${CYAN}[1/6] Checking environment & AWS identity...${NC}"

# Check Terraform
if ! command -v terraform >/dev/null 2>&1; then
  echo -e "${RED}Error: 'terraform' is not installed or not found in PATH.${NC}" >&2
  exit 1
fi

# Detect Python binary
PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="python"
else
  echo -e "${RED}Error: Python 3 is required but neither 'python3' nor 'python' was found in PATH.${NC}" >&2
  exit 1
fi

# Check AWS CLI & Get Account ID
if ! command -v aws >/dev/null 2>&1; then
  echo -e "${RED}Error: AWS CLI ('aws') is required to purge Object-Locked buckets and verify cleanup.${NC}" >&2
  exit 1
fi

IDENTITY_JSON=$(aws sts get-caller-identity --output json 2>/dev/null || true)
if [ -z "$IDENTITY_JSON" ]; then
  echo -e "${RED}Error: Unable to locate active AWS credentials. Run 'aws configure' or export AWS keys.${NC}" >&2
  exit 1
fi

ACCOUNT_ID=$(echo "$IDENTITY_JSON" | grep -o '"Account": *"[^"]*"' | cut -d'"' -f4)
CALLER_ARN=$(echo "$IDENTITY_JSON" | grep -o '"Arn": *"[^"]*"' | cut -d'"' -f4)

echo -e "  ${GREEN}✓${NC} AWS Account ID : ${BOLD}${ACCOUNT_ID}${NC}"
echo -e "  ${GREEN}✓${NC} Caller ARN     : ${CALLER_ARN}"
echo -e "  ${GREEN}✓${NC} Terraform      : $(terraform version -json 2>/dev/null | grep -o '"version": *"[^"]*"' | cut -d'"' -f4 || echo "available")"
echo ""

# ------------------------------------------------------------------------------
# 2. Confirmation Guard
# ------------------------------------------------------------------------------
echo -e "${YELLOW}=======================================================${NC}"
echo -e "${BOLD}${YELLOW}              CONFIRM DESTRUCTIVE ACTION${NC}"
echo -e "${YELLOW}=======================================================${NC}"
echo -e "This script will permanently destroy:"
echo -e "  • S3 Buckets & WORM-locked audit snapshots (with governance bypass)"
echo -e "  • CloudTrail trail ('CSPM-Events') and all event selectors"
echo -e "  • Lambda functions (9) and EventBridge rules"
echo -e "  • DynamoDB tables ('CspmFindings', 'RemediationAuditLog')"
echo -e "  • SQS queues and SNS alert topics"
echo -e "  • Cloudflare Worker and subdomain routes"
echo -e "  • IAM roles and execution policies"
echo ""
echo -e "To proceed with teardown, type: ${BOLD}${RED}DESTROY${NC}"
echo -e "Any other input will cancel and leave all resources untouched."
echo ""
read -r -p "Confirmation: " CONFIRM_INPUT
echo ""

if [ "$CONFIRM_INPUT" != "DESTROY" ]; then
  echo -e "${YELLOW}Teardown cancelled by user (input: '${CONFIRM_INPUT}').${NC}"
  echo "No resources were modified."
  exit 0
fi

echo -e "${GREEN}Confirmation received ('DESTROY'). Beginning teardown...${NC}"
echo ""

# ------------------------------------------------------------------------------
# 3. Purge S3 Objects & Governance Lock Bypass
# ------------------------------------------------------------------------------
echo -e "${CYAN}[2/6] Stopping CloudTrail delivery before purging its bucket...${NC}"

TRAIL_FOUND=$(aws cloudtrail describe-trails --trail-name-list "CSPM-Events" \
  --region "us-east-1" --query 'trailList[0].Name' --output text 2>/dev/null || true)
if [ -n "$TRAIL_FOUND" ] && [ "$TRAIL_FOUND" != "None" ]; then
  TRAIL_LOGGING=$(aws cloudtrail get-trail-status --name "CSPM-Events" \
    --region "us-east-1" --query 'IsLogging' --output text)
  if [ "$TRAIL_LOGGING" = "True" ]; then
    if ! aws cloudtrail stop-logging --name "CSPM-Events" --region "us-east-1"; then
      echo -e "${RED}Could not stop CSPM-Events. Stopping teardown to avoid racing CloudTrail writes.${NC}" >&2
      exit 1
    fi
    for attempt in $(seq 1 30); do
      TRAIL_LOGGING=$(aws cloudtrail get-trail-status --name "CSPM-Events" \
        --region "us-east-1" --query 'IsLogging' --output text)
      [ "$TRAIL_LOGGING" = "False" ] && break
      sleep 2
    done
    if [ "$TRAIL_LOGGING" != "False" ]; then
      echo -e "${RED}CloudTrail is still logging; stopping teardown before bucket purge.${NC}" >&2
      exit 1
    fi
    echo -e "  ${GREEN}CloudTrail logging stopped. Waiting for in-flight delivery to settle...${NC}"
    sleep 30
  else
    echo -e "  ${GREEN}CloudTrail logging is already stopped.${NC}"
  fi
else
  echo -e "  ${GREEN}CloudTrail trail is already absent.${NC}"
fi
echo ""

echo -e "${CYAN}[3/6] Purging S3 buckets (bypassing Governance Object Lock)...${NC}"

if ! "$PYTHON_BIN" "$ROOT_DIR/scripts/purge_s3_buckets.py" --account "$ACCOUNT_ID" --region "us-east-1"; then
  echo ""
  echo -e "${YELLOW}  ! S3 bucket purge encountered errors. If objects remain locked,${NC}"
  echo -e "${YELLOW}    verify your IAM user has the 's3:BypassGovernanceRetention' permission.${NC}"
  echo -e "${RED}    Stopping before Terraform destroy because bucket contents were not verified empty.${NC}"
  exit 1
fi
echo ""

# ------------------------------------------------------------------------------
# 4. Prepare Terraform Variables & Run Terraform Destroy
# ------------------------------------------------------------------------------
echo -e "${CYAN}[4/6] Executing Terraform Destroy...${NC}"

# If dashboard.auto.tfvars.json doesn't exist, provide a compliant dummy verifier so TF schema validates
CREATED_TEMP_VERIFIER=false
VERIFIER_FILE="$TF_DIR/dashboard.auto.tfvars.json"
if [ ! -f "$VERIFIER_FILE" ]; then
  echo '{"dashboard_password_verifier": "pbkdf2_sha256$100000$7BnMidHZOE4rULLIxnVhr2ob-EXBLngcCIMIPJdmJM4$LHpp2LSvIgBZlnzAB4Fsve1uBP_odz7Q6cpYig_lhVU"}' > "$VERIFIER_FILE"
  CREATED_TEMP_VERIFIER=true
fi

# Ensure Cloudflare API Token is set for tearing down worker
if [ -z "${TF_VAR_cloudflare_api_token:-}" ]; then
  # Check if present in terraform.tfvars
  if [ -f "$TF_DIR/terraform.tfvars" ] && grep -q 'cloudflare_api_token' "$TF_DIR/terraform.tfvars" 2>/dev/null; then
    true
  else
    echo -e "${YELLOW}Cloudflare API Token needed to undeploy the Cloudflare Worker.${NC}"
    read -r -s -p "Enter Cloudflare API Token: " CF_TOKEN
    echo ""
    export TF_VAR_cloudflare_api_token="$CF_TOKEN"
  fi
fi

# Set dummy username if missing
export TF_VAR_dashboard_username="${TF_VAR_dashboard_username:-admin}"

# Run terraform destroy with live terminal streaming. CloudTrail may deliver an
# in-flight log object after the pre-destroy purge; if that makes bucket deletion
# fail, purge the owned buckets again and retry the remaining Terraform destroy.
run_terraform_destroy() (
  cd "$TF_DIR"
  terraform destroy -auto-approve
)

if ! run_terraform_destroy; then
  echo ""
  echo -e "${YELLOW}Terraform destroy did not complete. Rechecking and purging the CSPM S3 buckets before one retry...${NC}"
  echo -e "${YELLOW}Waiting briefly for any in-flight CloudTrail delivery to settle.${NC}"
  sleep 30

  if ! "$PYTHON_BIN" "$ROOT_DIR/scripts/purge_s3_buckets.py" --account "$ACCOUNT_ID" --region "us-east-1"; then
    echo -e "${RED}S3 retry purge failed. Resolve the reported bucket or permission issue, then run destroy.sh again.${NC}" >&2
    exit 1
  fi

  echo ""
  echo -e "${CYAN}Retrying Terraform destroy once...${NC}"
  if ! run_terraform_destroy; then
    echo -e "${RED}Terraform destroy still failed after the S3 cleanup retry. Review the Terraform error above and rerun destroy.sh after resolving it.${NC}" >&2
    exit 1
  fi
fi

# Clean up temporary verifier if created
if [ "$CREATED_TEMP_VERIFIER" = true ]; then
  rm -f "$VERIFIER_FILE"
fi
echo ""

# ------------------------------------------------------------------------------
# 5. Post-Destroy Verification Check
# ------------------------------------------------------------------------------
echo -e "${CYAN}[5/6] Running Post-Destroy Verification Check across AWS...${NC}"

VERIFY_EXIT=0
"$PYTHON_BIN" "$ROOT_DIR/scripts/verify_cleanup.py" --account "$ACCOUNT_ID" --region "us-east-1" || VERIFY_EXIT=$?

echo ""

# ------------------------------------------------------------------------------
# 6. Final Summary
# ------------------------------------------------------------------------------
echo -e "${CYAN}[6/6] Teardown Summary${NC}"
if [ $VERIFY_EXIT -eq 0 ]; then
  echo -e "${GREEN}=======================================================${NC}"
  echo -e "${BOLD}${GREEN}        TEARDOWN AND CLEANUP COMPLETED!${NC}"
  echo -e "${GREEN}=======================================================${NC}"
  echo -e "  ${GREEN}✓${NC} All S3 buckets, versions, and delete markers purged."
  echo -e "  ${GREEN}✓${NC} CloudTrail trail and event selectors destroyed."
  echo -e "  ${GREEN}✓${NC} All Lambda functions and EventBridge rules removed."
  echo -e "  ${GREEN}✓${NC} DynamoDB findings and audit tables deleted."
  echo -e "  ${GREEN}✓${NC} SQS queues and SNS alert topics deleted."
  echo -e "  ${GREEN}✓${NC} IAM roles and execution policies removed."
  echo -e "  ${GREEN}✓${NC} Cloudflare Worker script and bindings undeployed."
  echo -e "${GREEN}=======================================================${NC}"
else
  echo -e "${YELLOW}=======================================================${NC}"
  echo -e "${BOLD}${YELLOW}         TEARDOWN FINISHED WITH WARNINGS${NC}"
  echo -e "${YELLOW}=======================================================${NC}"
  echo -e "Some resources were reported as still present in the verification audit."
  echo -e "Check the audit log above and reconcile any remaining AWS resources."
  echo -e "${YELLOW}=======================================================${NC}"
fi
