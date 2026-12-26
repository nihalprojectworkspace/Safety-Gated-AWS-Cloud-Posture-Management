#!/usr/bin/env bash
# ==============================================================================
# CSPM Interactive Deployment Script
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

# Ensure temporary plan files are cleaned up on exit
cleanup() {
  rm -f "$TF_DIR/tfplan" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo -e "${BLUE}=======================================================${NC}"
echo -e "${BOLD}${CYAN}   Cloud Security Posture Management (CSPM) Deployer${NC}"
echo -e "${BLUE}=======================================================${NC}"
echo ""

# ------------------------------------------------------------------------------
# 1. Prerequisites Check
# ------------------------------------------------------------------------------
echo -e "${CYAN}[1/6] Checking prerequisites...${NC}"

# Check Terraform
if ! command -v terraform >/dev/null 2>&1; then
  echo -e "${RED}Error: 'terraform' is not installed or not found in PATH.${NC}" >&2
  echo "Please install Terraform >= 1.9.0 from https://developer.hashicorp.com/terraform/downloads" >&2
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

# Check AWS CLI & Credentials
DETECTED_ACCOUNT=""
DETECTED_ARN=""
if command -v aws >/dev/null 2>&1; then
  if IDENTITY_JSON=$(aws sts get-caller-identity --output json 2>/dev/null); then
    DETECTED_ACCOUNT=$(echo "$IDENTITY_JSON" | grep -o '"Account": *"[^"]*"' | cut -d'"' -f4 || true)
    DETECTED_ARN=$(echo "$IDENTITY_JSON" | grep -o '"Arn": *"[^"]*"' | cut -d'"' -f4 || true)
    echo -e "  ${GREEN}✓${NC} AWS CLI configured (Account: ${BOLD}${DETECTED_ACCOUNT}${NC}, Caller: ${DETECTED_ARN})"
  else
    echo -e "  ${YELLOW}!${NC} AWS credentials not active via CLI. Ensure AWS environment variables or IAM role are available."
  fi
else
  echo -e "  ${YELLOW}!${NC} 'aws' CLI not found. Terraform will use default AWS provider credentials."
fi

echo -e "  ${GREEN}✓${NC} Terraform binary: $(terraform version -json 2>/dev/null | grep -o '"version": *"[^"]*"' | cut -d'"' -f4 || echo "available")"
echo -e "  ${GREEN}✓${NC} Python interpreter: $($PYTHON_BIN --version 2>&1)"
echo ""

# ------------------------------------------------------------------------------
# 2. Build Worker & Lambda Artifacts
# ------------------------------------------------------------------------------
echo -e "${CYAN}[2/6] Building deployment bundles...${NC}"

echo -n "  Building Cloudflare Worker bundle (worker.js)... "
"$PYTHON_BIN" "$ROOT_DIR/cloudflare/build_worker.py" >/dev/null
echo -e "${GREEN}✓ Done${NC}"

echo -n "  Packaging Dashboard API Lambda (dashboard_api.zip)... "
"$PYTHON_BIN" "$ROOT_DIR/aws/lambda_functions/dashboard_api/build_package.py" >/dev/null
echo -e "${GREEN}✓ Done${NC}"
echo ""

# ------------------------------------------------------------------------------
# 3. Interactive Credentials & Configuration
# ------------------------------------------------------------------------------
echo -e "${CYAN}[3/6] Gathering deployment credentials...${NC}"

# A. Dashboard Username
read -r -p "Enter Dashboard Username [default: admin]: " INPUT_USER
DASHBOARD_USER="${INPUT_USER:-admin}"
echo -e "  Username set to: ${BOLD}${DASHBOARD_USER}${NC}"
echo ""

# B. Dashboard Password & PBKDF2 Generation
while true; do
  read -r -s -p "Enter Dashboard Password (min 8 chars): " PASS1
  echo ""
  if [ "${#PASS1}" -lt 8 ]; then
    echo -e "${RED}  Password must be at least 8 characters. Please try again.${NC}"
    continue
  fi
  read -r -s -p "Confirm Dashboard Password: " PASS2
  echo ""
  if [ "$PASS1" != "$PASS2" ]; then
    echo -e "${RED}  Passwords do not match. Please try again.${NC}"
    continue
  fi
  break
done

echo -n "  Generating secure PBKDF2-SHA256 password verifier... "
export TEMP_PASS="$PASS1"
"$PYTHON_BIN" "$ROOT_DIR/scripts/provision_dashboard.py" \
  --output "$TF_DIR/dashboard.auto.tfvars.json" \
  --password-env TEMP_PASS \
  --overwrite >/dev/null
unset TEMP_PASS
unset PASS1
unset PASS2
echo -e "${GREEN}✓ Saved to dashboard.auto.tfvars.json${NC}"
echo ""

# C. Cloudflare API Token
while true; do
  read -r -s -p "Enter Cloudflare API Token (Workers Scripts: Edit): " CF_TOKEN
  echo ""
  if [ -z "$CF_TOKEN" ]; then
    echo -e "${RED}  Cloudflare API Token cannot be empty.${NC}"
    continue
  fi
  break
done
echo -e "  ${GREEN}✓${NC} Cloudflare API Token received."
echo ""

# D. Setup terraform.tfvars if missing or incomplete
TFVARS_FILE="$TF_DIR/terraform.tfvars"
ask_yes_no() {
  local answer
  while true; do
    read -r -p "  $1 " answer
    case "$answer" in
      [Yy]) return 0 ;;
      ""|[Nn]) return 1 ;;
      *) echo -e "${RED}  Incorrect option. Please answer Y or N.${NC}" ;;
    esac
  done
}

if [ ! -f "$TFVARS_FILE" ]; then
  echo -e "${YELLOW}No terraform.tfvars found. Let's configure your environment:${NC}"

  # Alert email
  read -r -p "  Alert Notification Email: " ALERT_EMAIL
  while [ -z "$ALERT_EMAIL" ]; do
    echo -e "${RED}  Alert email is required for SNS notifications.${NC}"
    read -r -p "  Alert Notification Email: " ALERT_EMAIL
  done

  # Cloudflare Account ID
  read -r -p "  Cloudflare Account ID (32 hex characters): " CF_ACCOUNT_ID
  while [[ ! "$CF_ACCOUNT_ID" =~ ^[a-f0-9]{32}$ ]]; do
    echo -e "${RED}  Invalid account ID. Must be exactly 32 hex characters.${NC}"
    read -r -p "  Cloudflare Account ID (32 hex characters): " CF_ACCOUNT_ID
  done

  # Cloudflare Workers Subdomain
  read -r -p "  Cloudflare Workers Subdomain (e.g. 'my-org' without .workers.dev): " WORKERS_SUBDOMAIN
  while [ -z "$WORKERS_SUBDOMAIN" ]; do
    echo -e "${RED}  Workers subdomain is required.${NC}"
    read -r -p "  Cloudflare Workers Subdomain: " WORKERS_SUBDOMAIN
  done

  # Worker name
  read -r -p "  Worker Name [default: cspm-dashboard]: " INPUT_WORKER_NAME
  WORKER_NAME="${INPUT_WORKER_NAME:-cspm-dashboard}"

  # IAM Operator ARN
  DEFAULT_OPERATOR="${DETECTED_ARN:-arn:aws:iam::123456789012:user/admin}"
  read -r -p "  Audit Retention Operator ARN [default: ${DEFAULT_OPERATOR}]: " INPUT_OPERATOR
  OPERATOR_ARN="${INPUT_OPERATOR:-$DEFAULT_OPERATOR}"

  # Break-glass principal ARN
  read -r -p "  Never-Touch / Break-Glass Principal ARN [default: ${OPERATOR_ARN}]: " INPUT_BREAKGLASS
  BREAKGLASS_ARN="${INPUT_BREAKGLASS:-$OPERATOR_ARN}"

  # Enable remediation mode
  ENABLE_REMEDIATION="false"
  if ask_yes_no "Enable automated remediation writes? [y/N]"; then
    ENABLE_REMEDIATION="true"
  fi

  # Collect resource protections and explicit mutation/trust scopes.
  PROTECTED_RESOURCES=()
  MUTATION_IAM_KEYS=()
  MUTATION_ROLE_TRUST=()
  MUTATION_SECRET_POLICY=()
  TRUSTED_AWS=()
  TRUSTED_SERVICE=()
  TRUSTED_FEDERATED=()

  if ask_yes_no "Add a resource ARN or pattern to protect from remediation? [y/N]"; then
    while true; do
      read -r -p "  Protected resource ARN or pattern: " RESOURCE_ARN
      while [ -z "$RESOURCE_ARN" ]; do
        echo -e "${RED}  The resource ARN or pattern cannot be empty.${NC}"
        read -r -p "  Protected resource ARN or pattern: " RESOURCE_ARN
      done
      PROTECTED_RESOURCES+=("$RESOURCE_ARN")
      echo -e "  ${GREEN}✓${NC} Added protected resource."
      if ! ask_yes_no "Add another protected resource? [y/N]"; then
        break
      fi
    done
  fi

  if ask_yes_no "Add a resource to an automated remediation scope? [y/N]"; then
    while true; do
      while true; do
        read -r -p "  Scope type: [I]AM access key, [R]ole trust, or [S]ecret policy: " SCOPE_CHOICE
        case "$SCOPE_CHOICE" in
          [Ii]) SCOPE_KIND="iam_key"; SCOPE_LABEL="IAM access key"; break ;;
          [Rr]) SCOPE_KIND="role_trust"; SCOPE_LABEL="role trust"; break ;;
          [Ss]) SCOPE_KIND="secret_policy"; SCOPE_LABEL="secret policy"; break ;;
          *) echo -e "${RED}  Incorrect option. Choose I, R, or S.${NC}" ;;
        esac
      done
      read -r -p "  AWS ARN or pattern for the ${SCOPE_LABEL} scope: " RESOURCE_ARN
      while [ -z "$RESOURCE_ARN" ]; do
        echo -e "${RED}  The resource ARN or pattern cannot be empty.${NC}"
        read -r -p "  AWS ARN or pattern for the ${SCOPE_LABEL} scope: " RESOURCE_ARN
      done
      case "$SCOPE_KIND" in
        iam_key) MUTATION_IAM_KEYS+=("$RESOURCE_ARN") ;;
        role_trust) MUTATION_ROLE_TRUST+=("$RESOURCE_ARN") ;;
        secret_policy) MUTATION_SECRET_POLICY+=("$RESOURCE_ARN") ;;
      esac
      echo -e "  ${GREEN}✓${NC} Added ${SCOPE_LABEL} scope."
      if ! ask_yes_no "Add another remediation scope? [y/N]"; then
        break
      fi
    done
  fi

  if ask_yes_no "Add a trusted principal? [y/N]"; then
    while true; do
      while true; do
        read -r -p "  Principal type: [A]WS, [S]ervice, or [F]ederated: " PRINCIPAL_CHOICE
        case "$PRINCIPAL_CHOICE" in
          [Aa]) PRINCIPAL_KIND="AWS"; break ;;
          [Ss]) PRINCIPAL_KIND="Service"; break ;;
          [Ff]) PRINCIPAL_KIND="Federated"; break ;;
          *) echo -e "${RED}  Incorrect option. Choose A, S, or F.${NC}" ;;
        esac
      done
      read -r -p "  Trusted ${PRINCIPAL_KIND} principal (ARN, account, or service name): " PRINCIPAL_VALUE
      while [ -z "$PRINCIPAL_VALUE" ]; do
        echo -e "${RED}  The trusted principal cannot be empty.${NC}"
        read -r -p "  Trusted ${PRINCIPAL_KIND} principal (ARN, account, or service name): " PRINCIPAL_VALUE
      done
      case "$PRINCIPAL_KIND" in
        AWS) TRUSTED_AWS+=("$PRINCIPAL_VALUE") ;;
        Service) TRUSTED_SERVICE+=("$PRINCIPAL_VALUE") ;;
        Federated) TRUSTED_FEDERATED+=("$PRINCIPAL_VALUE") ;;
      esac
      echo -e "  ${GREEN}✓${NC} Added trusted ${PRINCIPAL_KIND} principal."
      if ! ask_yes_no "Add another trusted principal? [y/N]"; then
        break
      fi
    done
  fi

  tf_list() {
    local value output=""
    for value in "$@"; do
      value=${value//\\/\\\\}
      value=${value//\"/\\\"}
      printf -v output '%s  "%s",\n' "$output" "$value"
    done
    printf '%s' "$output"
  }

  # Generate terraform.tfvars
  cat <<EOF > "$TFVARS_FILE"
# Generated by deploy.sh
enable_remediation           = ${ENABLE_REMEDIATION}
alert_email                  = "${ALERT_EMAIL}"
cloudflare_account_id        = "${CF_ACCOUNT_ID}"
workers_subdomain            = "${WORKERS_SUBDOMAIN}"
worker_name                  = "${WORKER_NAME}"
dashboard_username           = "${DASHBOARD_USER}"
audit_retention_operator_arn = "${OPERATOR_ARN}"
never_touch_principals       = ["${BREAKGLASS_ARN}"]
protected_resources          = [
$(tf_list "${PROTECTED_RESOURCES[@]}")]
mutation_resource_scopes     = {
  iam_key       = [
$(tf_list "${MUTATION_IAM_KEYS[@]}")]
  role_trust    = [
$(tf_list "${MUTATION_ROLE_TRUST[@]}")]
  secret_policy = [
$(tf_list "${MUTATION_SECRET_POLICY[@]}")]
}
trusted_principals            = {
  AWS       = [
$(tf_list "${TRUSTED_AWS[@]}")]
  Service   = [
$(tf_list "${TRUSTED_SERVICE[@]}")]
  Federated = [
$(tf_list "${TRUSTED_FEDERATED[@]}")]
}
EOF
  echo -e "  ${GREEN}✓${NC} Created aws/terraform/terraform.tfvars"
  echo ""
fi

# Export TF environment variables for interactive credentials
export TF_VAR_cloudflare_api_token="$CF_TOKEN"
export TF_VAR_dashboard_username="$DASHBOARD_USER"

# ------------------------------------------------------------------------------
# 4. Terraform Init
# ------------------------------------------------------------------------------
echo -e "${CYAN}[4/6] Initializing Terraform...${NC}"
(
  cd "$TF_DIR"
  terraform init
)
echo ""

# ------------------------------------------------------------------------------
# 5. Terraform Plan
# ------------------------------------------------------------------------------
echo -e "${CYAN}[5/6] Creating execution plan...${NC}"
(
  cd "$TF_DIR"
  terraform plan -out=tfplan
)
echo ""

# ------------------------------------------------------------------------------
# 6. User Confirmation & Apply
# ------------------------------------------------------------------------------
echo -e "${YELLOW}=======================================================${NC}"
echo -e "${BOLD}${YELLOW}               CONFIRM DEPLOYMENT${NC}"
echo -e "${YELLOW}=======================================================${NC}"
echo -e "Review the execution plan printed above."
echo -e "To apply these changes to your AWS account, type: ${BOLD}${GREEN}DEPLOY${NC}"
echo -e "Any other input will safely abort the deployment."
echo ""
read -r -p "Confirmation: " CONFIRM_INPUT
echo ""

if [ "$CONFIRM_INPUT" = "DEPLOY" ]; then
  echo -e "${GREEN}Confirmation received ('DEPLOY'). Applying changes...${NC}"
  echo ""
  (
    cd "$TF_DIR"
    terraform apply tfplan
    rm -f tfplan
  )

  # Fetch outputs
  DASHBOARD_URL=""
  if [ -f "$TF_DIR/terraform.tfstate" ]; then
    DASHBOARD_URL=$(cd "$TF_DIR" && terraform output -raw dashboard_url 2>/dev/null || echo "")
  fi

  echo ""
  echo -e "${GREEN}=======================================================${NC}"
  echo -e "${BOLD}${GREEN}            DEPLOYMENT COMPLETE!${NC}"
  echo -e "${GREEN}=======================================================${NC}"
  if [ -n "$DASHBOARD_URL" ]; then
    echo -e "  ${BOLD}Dashboard URL:${NC} ${CYAN}${DASHBOARD_URL}${NC}"
  fi
  echo -e "  ${BOLD}Username:${NC}      ${DASHBOARD_USER}"
  echo -e "  ${BOLD}Password:${NC}      [Configured]"
  echo ""
  echo -e "${BOLD}Post-Deployment Checklist:${NC}"
  echo -e "  1. Check your email inbox and click ${BOLD}Confirm subscription${NC} on the AWS SNS alert email."
  echo -e "  2. Navigate to your Dashboard URL and sign in using your credentials."
  echo -e "${GREEN}=======================================================${NC}"
else
  echo -e "${YELLOW}Deployment cancelled by user (input: '${CONFIRM_INPUT}').${NC}"
  echo "No changes were applied to your AWS account."
  cleanup
  exit 0
fi
