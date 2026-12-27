# CSPM: AWS posture remediation and investigation

An AWS CSPM demo with three scoped remediation playbooks, CloudTrail activity investigation, retained audit records, SNS notifications, and a Cloudflare dashboard.

## Before deployment

Install these tools and have access to the accounts you intend to use:

- **AWS account and credentials** with permission to provision the project's Terraform resources. The AWS provider is configured for `us-east-1`. Configure credentials with an AWS CLI profile, IAM Identity Center, or an environment supported by the AWS SDK/Terraform. Check the selected identity with `aws sts get-caller-identity`.
- **Terraform 1.9 or newer** available on `PATH`.
- **Python 3.10 or newer** available as `python3` or `python`.
- **Cloudflare account** with a Workers `workers.dev` subdomain, its 32-character account ID, and an API token allowed to edit Workers scripts.
- **An alert email address**. Confirm the SNS subscription message sent during deployment before expecting email notifications.
- A protected operator and break-glass IAM identity. Their ARNs are required so CSPM can avoid modifying them.

The deployment script asks for a dashboard username and password and a Cloudflare API token. The password is converted locally into a salted PBKDF2 verifier; the plaintext password is not stored in Terraform configuration. The Cloudflare token is passed to Terraform through the process environment and is not written into `terraform.tfvars`.

## Clone the repository

Clone the repository from its GitHub page, then change into the cloned project directory.

```bash
# Copy the clone command from the repository's GitHub page, then:
cd path/to/cloned-repository
```

## Configure and deploy

### Windows

Use **Git Bash** or **WSL**. PowerShell by itself does not run these Bash scripts.

In Git Bash, from the repository directory:

```bash
./deploy.sh
```

If Git Bash reports that the script is not executable, run `bash deploy.sh`.

In WSL, use the corresponding mounted path, for example:

```bash
cd /mnt/c/path/to/repository
bash deploy.sh
```

### macOS and Linux

From the repository directory:

```bash
chmod +x deploy.sh
./deploy.sh
```

### What `deploy.sh` asks and does

The script checks for Terraform and Python and reports whether the AWS CLI can identify the current account. It then builds the Cloudflare Worker bundle and dashboard API package, asks for dashboard credentials and a Cloudflare API token, and initializes Terraform.

If `aws/terraform/terraform.tfvars` does not exist, the script interactively creates it. It asks for:

- Alert email, Cloudflare account ID and Workers subdomain.
- Worker name (defaults to `cspm-dashboard`), audit-retention operator ARN, and never-touch/break-glass ARN (defaults to the operator ARN).
- Whether automated remediation writes should be enabled. The default is **No**.
- Zero or more protected resource ARNs or patterns.
- Zero or more mutation scopes. For each, choose IAM access key, role trust, or secret policy, then enter the corresponding ARN or pattern.
- Zero or more trusted principals. For each, choose AWS, Service, or Federated, then enter its ARN, account, or service name.

The list prompts accept upper- or lowercase choices and repeat until you answer `N` or press Enter. The script writes the selected values to the ignored `terraform.tfvars` file. It does not ask for a Cloudflare token in that file.

If `terraform.tfvars` already exists, the script leaves it unchanged and does not repeat those configuration prompts. Review or edit that file yourself before deploying updated scopes or other Terraform settings. The script then creates and displays a Terraform plan. Type the exact word `DEPLOY` to apply it; any other input aborts. It removes the temporary plan file when it exits.

After a successful apply, open the printed dashboard URL and confirm the SNS email subscription.

## Configure the playbooks

Edit the ignored local file `aws/terraform/terraform.tfvars`. Do not commit it. Start with `aws/terraform/terraform.tfvars.example` and replace each placeholder with values from your own AWS account. The values below are illustrative only.

```hcl
enable_remediation = true

protected_resources = [
  "arn:aws:iam::ACCOUNT_ID:user/EXAMPLE_KEY_USER",
  "arn:aws:iam::ACCOUNT_ID:role/EXAMPLE_ROLE",
  "arn:aws:secretsmanager:us-east-1:ACCOUNT_ID:secret:example/demo-secret-*",
]

mutation_resource_scopes = {
  iam_key       = ["arn:aws:iam::ACCOUNT_ID:user/EXAMPLE_KEY_USER"]
  role_trust    = ["arn:aws:iam::ACCOUNT_ID:role/EXAMPLE_ROLE"]
  secret_policy = ["arn:aws:secretsmanager:us-east-1:ACCOUNT_ID:secret:example/demo-secret-*"]
}

trusted_principals = {
  AWS       = ["arn:aws:iam::ACCOUNT_ID:user/EXAMPLE_TRUSTED_PRINCIPAL"]
  Service   = []
  Federated = []
}

used_key_policy = "review"
```

`protected_resources` permits CSPM to assess an exact target. `mutation_resource_scopes` separately gives the remediation Lambda permission to write to that target. Configure both for each playbook. For IAM keys, scope the **user ARN**, not only an access-key ARN. Secrets Manager appends a generated suffix to the secret ARN, so the `-*` pattern covers that suffix; verify the full ARN in Secrets Manager before applying.

Keep the deployment operator and break-glass identities in `never_touch_principals`. Keep `approved_exceptions` limited to resources CSPM should ignore. Do not add targets you want changed to either exclusion. A resource tag `AutoRemediate=false` also causes manual review.

After changing `terraform.tfvars`, run `deploy.sh` again so the configuration is applied. The script displays a plan before applying it.

### Playbook 1: IAM access key

Target an IAM user with no MFA device and an active access key. The remediation deactivates that key. The default `used_key_policy = "review"` escalates a key with recorded use for dependency review rather than disabling it. For a disposable test key that should be automatically deactivated, create a fresh unused key. Change the policy to `"repair"` only if your operational policy approves disabling used keys.

### Playbook 2: IAM role trust

Target the role ARN in both scopes. The role trust policy must contain an unapproved principal on an unconditional, supported `Allow` statement for the playbook to narrow it automatically. Put exact principals that should remain in `trusted_principals`. Leave the test principal out of that list. If removing untrusted principals would leave no `Allow` statement, the playbook escalates for manual review. Policies using conditions or `Not*` constructs also require review.

### Playbook 3: Secrets Manager resource policy

Target the full secret ARN (or a suffix pattern such as `secret:example/demo-secret-*`) in both scopes. Put principals that should remain in `trusted_principals`; leave the test principal out. The supported read actions are `secretsmanager:GetSecretValue` and `secretsmanager:BatchGetSecretValue`. A policy that would become empty is escalated unless the exact secret ARN is explicitly added to `approved_secret_policy_deletions`. Conditional and `Not*` policy forms require review.

## Trigger and observe a playbook

After applying the scopes and configuring an unsafe target, the CloudTrail EventBridge rules can dispatch a remediation automatically. To reconcile all currently inventoried resources on demand:

1. Open **AWS Console → Lambda → Functions → `cspm-posture-scanner`**.
2. Choose **Test**, create an event containing `{}`, and invoke it.
3. Check the dashboard or the relevant remediation Lambda's CloudWatch logs. Scanner dispatch is asynchronous, so allow time for the result to appear.

The scanner only acts on resources in the configured scope. A `Skipped` finding with “Outside explicitly configured protection scope” means the **deployed** `protected_resources` value did not match that resource when evaluated.

## Understanding results

### Remediation decisions

| Result | Meaning |
|---|---|
| **Fixed** | CSPM made the intended change and verified the resulting resource state. |
| **Escalated for review** | CSPM found a condition it cannot safely resolve automatically, such as a used key under the `review` policy, a role policy that would have no remaining `Allow`, or an unsupported conditional policy. No automatic repair is credited. Read the alert detail and review the resource manually. |
| **Skipped** | The target is excluded, outside `protected_resources`, or otherwise not eligible for automated remediation. The detail gives the reason. |
| **Failed** | A read, write, or post-write verification failed. Inspect the finding and Lambda logs before retrying. |
| **Resolved externally** | CSPM observed that the resource was already compliant or was fixed outside CSPM. This is not reported as a CSPM repair. |
| **Posture unknown** | CSPM could not establish the state needed to make a safe decision. Review permissions and the reported reason. |

### Investigation verdicts

Investigation verdicts are separate from remediation decisions. A fixed resource can still have an inconclusive investigation.

| Verdict | Meaning |
|---|---|
| **Activity observed** | Matching CloudTrail activity was found in the recorded query window. This is a signal for review, not proof of compromise. |
| **No activity observed** | No matching activity was found in the query scope, with coverage considered complete for that scope. It is not proof that no access occurred outside the queried scope. |
| **Inconclusive** | Telemetry, timing, attribution, or query coverage was insufficient to reach either of the above conclusions. Review the coverage and investigation status. |
| **Pending** | Investigation work has not reached a final verdict yet. |
| **Not assessed / not applicable** | No evidence verdict was established for that record or control. |

The **Signals sampled in latest assessments** card counts the bounded signal records included in the latest assessment for each visible finding. It is not a count of every CloudTrail event.

## Destroy the deployment

Run this only when you intend to remove the CSPM deployment and its retained data. `destroy.sh` asks you to type `DESTROY`, purges the CSPM S3 audit and CloudTrail bucket objects (including governance-locked object versions using the configured bypass), runs `terraform destroy`, then checks for remaining AWS resources. This is destructive and removes the stack and its audit records.

### Windows

Run from **Git Bash** or **WSL**, in the repository directory:

```bash
bash destroy.sh
```

### macOS and Linux

Run from the repository directory:

```bash
chmod +x destroy.sh
./destroy.sh
```

The destroy script requires AWS CLI credentials and permissions to purge the owned locked buckets, including `s3:BypassGovernanceRetention`, plus Terraform and Python. It also needs the Cloudflare API token so Terraform can remove the Worker. It reports remaining resources if verification finds any.
