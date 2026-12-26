#!/usr/bin/env python3
"""Empty CSPM S3 buckets with Object Lock (governance bypass); Terraform deletes them."""
import argparse
import json
import subprocess
import sys
import time


def purge_with_boto3(bucket_name, region):
    import boto3
    from botocore.exceptions import ClientError

    s3 = boto3.client('s3', region_name=region)
    try:
        s3.head_bucket(Bucket=bucket_name)
    except ClientError as e:
        code = e.response.get('Error', {}).get('Code', '')
        if code in ('404', 'NoSuchBucket'):
            print(f"  Bucket '{bucket_name}' does not exist (already deleted).")
            return True, None
        return False, f"HeadBucket failed: {e}"

    print(f"  Purging object versions and delete markers from '{bucket_name}'...")
    bypass_governance = bucket_name.startswith('cspm-audit-immutable-')
    total_deleted = 0
    empty_checks = 0
    for _ in range(300):
        try:
            page = s3.list_object_versions(Bucket=bucket_name, MaxKeys=1000)
            to_delete = [
                {'Key': item['Key'], 'VersionId': item['VersionId']}
                for item in page.get('Versions', []) + page.get('DeleteMarkers', [])
            ]
            if to_delete:
                delete_args = {
                    'Bucket': bucket_name,
                    'Delete': {'Objects': to_delete, 'Quiet': True},
                }
                if bypass_governance:
                    delete_args['BypassGovernanceRetention'] = True
                response = s3.delete_objects(**delete_args)
                errors = response.get('Errors', [])
                if errors:
                    err = errors[0]
                    return False, (f"Permission denied deleting locked object {err.get('Key')}: "
                                   f"{err.get('Code')} - {err.get('Message')}. Ensure your IAM identity "
                                   "has 's3:BypassGovernanceRetention'.")
                total_deleted += len(to_delete)
                empty_checks = 0
                continue

            # Also catch unversioned objects that do not appear in version listings.
            objects = s3.list_objects_v2(Bucket=bucket_name, MaxKeys=1).get('Contents', [])
            if objects:
                delete_args = {'Bucket': bucket_name, 'Key': objects[0]['Key']}
                if bypass_governance:
                    delete_args['BypassGovernanceRetention'] = True
                s3.delete_object(**delete_args)
                total_deleted += 1
                empty_checks = 0
                continue

            # Require three empty reads to catch delayed CloudTrail delivery.
            empty_checks += 1
            if empty_checks >= 3:
                print(f"  Purged {total_deleted} objects/versions/markers; bucket verified empty.")
                print("  Terraform will delete the empty bucket from its managed state.")
                return True, None
            time.sleep(5)
        except ClientError as e:
            hint = (" Check 's3:BypassGovernanceRetention' permission."
                    if bypass_governance else " Check S3 list/delete permissions.")
            return False, f"Failed listing or deleting objects: {e}.{hint}"

    return False, (f"Bucket '{bucket_name}' did not remain empty after repeated purge checks; "
                   "check for active writers and retry the destroy script.")


def purge_with_aws_cli(bucket_name, region):
    check = subprocess.run(
        ["aws", "s3api", "head-bucket", "--bucket", bucket_name, "--region", region],
        capture_output=True, text=True
    )
    if check.returncode != 0:
        if "404" in check.stderr or "NoSuchBucket" in check.stderr:
            print(f"  Bucket '{bucket_name}' does not exist (already deleted).")
            return True, None
        return False, f"HeadBucket failed: {check.stderr.strip()}"

    print(f"  Purging object versions and delete markers from '{bucket_name}' via AWS CLI...")
    bypass_governance = bucket_name.startswith('cspm-audit-immutable-')
    total_deleted = 0
    empty_checks = 0
    for _ in range(300):
        listed = subprocess.run(
            ["aws", "s3api", "list-object-versions", "--bucket", bucket_name,
             "--max-keys", "1000", "--no-paginate", "--region", region, "--output", "json"],
            capture_output=True, text=True
        )
        if listed.returncode != 0:
            return False, f"Failed listing object versions: {listed.stderr.strip()}"
        data = json.loads(listed.stdout or "{}")
        versions = data.get('Versions', []) + data.get('DeleteMarkers', [])
        if versions:
            items = [{'Key': item['Key'], 'VersionId': item['VersionId']} for item in versions]
            delete_cmd = ["aws", "s3api", "delete-objects", "--bucket", bucket_name,
                          "--delete", json.dumps({'Objects': items, 'Quiet': True})]
            if bypass_governance:
                delete_cmd.append("--bypass-governance-retention")
            delete_cmd += ["--region", region]
            result = subprocess.run(
                delete_cmd,
                capture_output=True, text=True
            )
            if result.returncode != 0:
                hint = (" Ensure 's3:BypassGovernanceRetention' permission."
                        if bypass_governance else " Check S3 list/delete permissions.")
                return False, f"Failed deleting objects: {result.stderr.strip()}.{hint}"
            deleted = json.loads(result.stdout or "{}")
            if deleted.get('Errors'):
                return False, f"Failed deleting object versions: {deleted['Errors'][0]}"
            total_deleted += len(items)
            empty_checks = 0
            continue

        listed_objects = subprocess.run(
            ["aws", "s3api", "list-objects-v2", "--bucket", bucket_name,
             "--max-keys", "1", "--no-paginate", "--region", region, "--output", "json"],
            capture_output=True, text=True
        )
        if listed_objects.returncode != 0:
            return False, f"Failed verifying bucket contents: {listed_objects.stderr.strip()}"
        objects = json.loads(listed_objects.stdout or "{}").get('Contents', [])
        if objects:
            delete_cmd = ["aws", "s3api", "delete-object", "--bucket", bucket_name,
                          "--key", objects[0]['Key']]
            if bypass_governance:
                delete_cmd.append("--bypass-governance-retention")
            delete_cmd += ["--region", region]
            removed = subprocess.run(
                delete_cmd,
                capture_output=True, text=True
            )
            if removed.returncode != 0:
                return False, f"Failed deleting object {objects[0]['Key']}: {removed.stderr.strip()}"
            total_deleted += 1
            empty_checks = 0
            continue

        empty_checks += 1
        if empty_checks >= 3:
            print(f"  Purged {total_deleted} objects/versions/markers; bucket verified empty.")
            print("  Terraform will delete the empty bucket from its managed state.")
            return True, None
        time.sleep(5)

    return False, (f"Bucket '{bucket_name}' did not remain empty after repeated purge checks; "
                   "check for active writers and retry the destroy script.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--account', required=True, help='AWS Account ID')
    parser.add_argument('--region', default='us-east-1', help='AWS Region (default: us-east-1)')
    args = parser.parse_args()

    buckets = [
        f"cspm-audit-immutable-{args.account}",
        f"cspm-cloudtrail-logs-{args.account}",
    ]

    use_boto3 = False
    try:
        import boto3
        use_boto3 = True
    except ImportError:
        pass

    all_success = True
    for bucket in buckets:
        print(f"\nProcessing bucket: {bucket}")
        if use_boto3:
            success, err = purge_with_boto3(bucket, args.region)
        else:
            success, err = purge_with_aws_cli(bucket, args.region)

        if not success:
            all_success = False
            print(f"  [ERROR] {err}")
            print(f"  WARNING: S3 Bucket '{bucket}' could not be emptied or deleted.")
            if bucket.startswith('cspm-audit-immutable-'):
                print("  Governance Object Lock requires 's3:BypassGovernanceRetention' IAM permission.")
            else:
                print("  Check S3 list/delete permissions for this bucket.")

    if not all_success:
        print("\nSome S3 buckets could not be completely emptied. Review the errors above.")
        sys.exit(2)
    print("\nAll target S3 buckets processed successfully.")


if __name__ == '__main__':
    main()
