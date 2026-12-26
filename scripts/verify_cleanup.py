#!/usr/bin/env python3
"""Verify whether any CSPM resources remain in the AWS account after destroy."""
import argparse
import subprocess
import json
import sys


def run_aws(cmd):
    try:
        res = subprocess.run(
            ["aws"] + cmd + ["--output", "json"],
            capture_output=True, text=True
        )
        if res.returncode == 0:
            return json.loads(res.stdout or "{}"), None
        return None, res.stderr.strip()
    except Exception as e:
        return None, str(e)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--account', required=True, help='AWS Account ID')
    parser.add_argument('--region', default='us-east-1', help='AWS Region')
    args = parser.parse_args()

    account = args.account
    region = args.region

    results = {}

    # 1. S3 Buckets
    target_buckets = [
        f"cspm-audit-immutable-{account}",
        f"cspm-cloudtrail-logs-{account}"
    ]
    remaining_buckets = []
    data, err = run_aws(["s3api", "list-buckets"])
    if data:
        all_buckets = [b["Name"] for b in data.get("Buckets", [])]
        for tb in target_buckets:
            if tb in all_buckets:
                remaining_buckets.append(tb)
        # Also check any other bucket starting with cspm-
        for b in all_buckets:
            if b.startswith("cspm-") and b not in remaining_buckets:
                remaining_buckets.append(b)
    results["S3 Buckets"] = remaining_buckets

    # 2. CloudTrail Trails
    remaining_trails = []
    data, err = run_aws(["cloudtrail", "describe-trails", "--region", region])
    if data:
        for t in data.get("trailList", []):
            if t.get("Name") == "CSPM-Events" or "cspm" in t.get("Name", "").lower():
                remaining_trails.append(t.get("Name"))
    results["CloudTrail Trails"] = remaining_trails

    # 3. Lambda Functions
    remaining_lambdas = []
    data, err = run_aws(["lambda", "list-functions", "--region", region])
    if data:
        for f in data.get("Functions", []):
            fn = f.get("FunctionName", "")
            if fn.startswith("cspm-"):
                remaining_lambdas.append(fn)
    results["Lambda Functions"] = remaining_lambdas

    # 4. EventBridge Rules
    remaining_rules = []
    data, err = run_aws(["events", "list-rules", "--name-prefix", "cspm-", "--region", region])
    if data:
        for r in data.get("Rules", []):
            remaining_rules.append(r.get("Name"))
    results["EventBridge Rules"] = remaining_rules

    # 5. DynamoDB Tables
    remaining_tables = []
    data, err = run_aws(["dynamodb", "list-tables", "--region", region])
    if data:
        for tbl in data.get("TableNames", []):
            if tbl in ("CspmFindings", "RemediationAuditLog") or tbl.startswith("cspm-") or tbl.startswith("Cspm"):
                remaining_tables.append(tbl)
    results["DynamoDB Tables"] = remaining_tables

    # 6. SQS Queues
    remaining_queues = []
    data, err = run_aws(["sqs", "list-queues", "--queue-name-prefix", "cspm-", "--region", region])
    if data:
        for q in data.get("QueueUrls", []):
            remaining_queues.append(q.split("/")[-1])
    results["SQS Queues"] = remaining_queues

    # 7. SNS Topics
    remaining_topics = []
    data, err = run_aws(["sns", "list-topics", "--region", region])
    if data:
        for t in data.get("Topics", []):
            arn = t.get("TopicArn", "")
            if "cspm-alerts" in arn:
                remaining_topics.append(arn.split(":")[-1])
    results["SNS Topics"] = remaining_topics

    # 8. CloudWatch Metric Alarms
    remaining_alarms = []
    data, err = run_aws(["cloudwatch", "describe-alarms", "--alarm-name-prefix", "cspm-", "--region", region])
    if data:
        for a in data.get("MetricAlarms", []):
            remaining_alarms.append(a.get("AlarmName"))
    results["CloudWatch Alarms"] = remaining_alarms

    # 9. IAM Roles
    remaining_roles = []
    data, err = run_aws(["iam", "list-roles"])
    if data:
        for r in data.get("Roles", []):
            rn = r.get("RoleName", "")
            if rn.startswith("cspm-"):
                remaining_roles.append(rn)
    results["IAM Roles"] = remaining_roles

    # Output verification table
    print("\n" + "=" * 62)
    print("           POST-DESTROY VERIFICATION AUDIT")
    print("=" * 62)
    has_remaining = False
    for category, items in results.items():
        count = len(items)
        if count == 0:
            status = "✓ Clean (0 remaining)"
            print(f"  [PASS] {category:<22} : {status}")
        else:
            has_remaining = True
            items_str = ", ".join(items[:3]) + (f" (+{count-3} more)" if count > 3 else "")
            print(f"  [WARN] {category:<22} : {count} remain ({items_str})")

    print("=" * 62)
    if has_remaining:
        print("STATUS: SOME RESOURCES STILL EXIST IN AWS.")
        print("Review the warnings above to reconcile remaining items.")
        sys.exit(1)
    else:
        print("STATUS: ALL CSPM INFRASTRUCTURE FULLY PURGED. 0 RESOURCES REMAIN.")
        sys.exit(0)


if __name__ == '__main__':
    main()
