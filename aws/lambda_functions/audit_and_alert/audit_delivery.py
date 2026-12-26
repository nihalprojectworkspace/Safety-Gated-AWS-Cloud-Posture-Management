"""Retryable audit outbox: version-specific WORM receipt, dashboard row and SNS."""
import base64
import hashlib
import json
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from zoneinfo import ZoneInfo
import boto3
from botocore.exceptions import ClientError
from cspm_common.state import Store


def wire(value):
    if isinstance(value, Decimal):
        return int(value)
    raise TypeError(type(value).__name__)


# ---------------------------------------------------------------------------
# Human-readable email formatting helpers
# ---------------------------------------------------------------------------

def _label(value, *, default='Unknown'):
    """Convert snake_case / UPPER_CASE enum values to readable Title Case words."""
    if not value:
        return default
    return str(value).replace('_', ' ').title()


def _fmt_time(value, *, default='Unknown'):
    """Return a human-readable IST timestamp string, or *default* if absent."""
    if not value:
        return default
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=ZoneInfo('Asia/Kolkata')).strftime('%Y-%m-%d %H:%M:%S IST')
        except Exception:
            return str(value)
    try:
        parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(ZoneInfo('Asia/Kolkata')).strftime('%Y-%m-%d %H:%M:%S IST')
    except (TypeError, ValueError):
        return str(value)


def _resource_name(arn):
    value = str(arn or '')
    if '/access-key/' in value:
        value = value.split('/access-key/', 1)[0]
    if ':secret:' in value:
        return re.sub(r'-[A-Za-z0-9]{6}$', '', value.split(':secret:', 1)[1])
    return value.rsplit('/', 1)[-1] if '/' in value else value


def _source_actor(record):
    source = record.get('source') or record.get('candidate') or {}
    return source.get('actor') or record.get('actor') or record.get('actor_arn') or 'scanner'


def _source_time(record):
    source = record.get('source') or record.get('candidate') or {}
    return (source.get('event_time') or record.get('event_time') or record.get('detected_at') or
            record.get('created_at') or record.get('timestamp'))


def _remediation_body(record, receipt):
    """Plain-text remediation email with the requested concise field set."""
    actor = _source_actor(record)
    action = record.get('action_taken', '')
    status_map = {
        'FIXED': 'Fixed',
        'ESCALATED_FOR_REVIEW': 'Escalated for manual review',
        'SKIPPED_EXCEPTION': 'Skipped by exception policy',
        'FAILED': 'Failed',
        'POSTURE_UNKNOWN': 'Posture unknown',
        'RESOLVED_EXTERNALLY': 'Resolved externally',
    }
    return '\n'.join([
        'CSPM Security Alert: Remediation Decision',
        '',
        f'Resource affected : {_resource_name(record.get("resource_id"))}',
        f'Resource ARN      : {record.get("resource_id", "Unknown")}',
        f'Actor             : {actor}',
        f'Time (IST)        : {_fmt_time(_source_time(record))}',
        f'Action Taken      : {status_map.get(action, _label(action))}',
    ])


def _evidence_body(record, receipt):
    """Plain-text email body for an investigation (EVIDENCE) result."""
    evidence = record.get('evidence', {})
    status = evidence.get('status', record.get('action_taken', ''))
    verdict_map = {
        'ACTIVITY_OBSERVED': 'Activity Observed — review caller context',
        'INCONCLUSIVE': 'Inconclusive — telemetry gaps limit confidence',
        'CLEAR': 'Clear — no suspicious activity detected',
    }
    verdict_line = verdict_map.get(status, _label(status))

    lines = [
        'CSPM Investigation Result',
        '',
        f'Resource name : {_resource_name(record.get("resource_id"))}',
        f'Resource ARN  : {record.get("resource_id", "Unknown")}',
        f'Result        : {verdict_line}',
    ]
    return '\n'.join(lines)


# ---------------------------------------------------------------------------
# Core notification builder — returns (subject, payload, body)
# payload is the internal JSON record kept for WORM/dashboard storage.
# body is the human-readable plain-text SNS message.
# ---------------------------------------------------------------------------

def notification(record, receipt, outbox_id):
    """Keep evidence interpretation, remediation, and immutable receipt distinct."""
    evidence = record.get('evidence', {})
    evidence_record = record.get('record_kind') == 'EVIDENCE'
    status = evidence.get('status', record['action_taken'])
    label = {'ACTIVITY_OBSERVED': 'Activity observed - review context',
             'INCONCLUSIVE': 'Investigation inconclusive - review'}.get(status, status)
    payload = {
        'event_id': record['event_id'], 'finding_id': record.get('finding_id'),
        'episode_id': record.get('episode_id'), 'revision': record.get('revision'),
        'assessment_id': record.get('assessment_id'), 'evidence_version': record.get('evidence_version'),
        'outbox_record_id': outbox_id,
        'episode_record_id': record.get('episode_record_id') or ('EPISODE#'+record['episode_id'] if record.get('episode_id') else None),
        'resource': record['resource_id'], 'control': record['misconfiguredService'],
        'remediation_status': record.get('remediation_status') if evidence_record or record.get('schema_version') == 2 else
            (None if record['action_taken'] in ('POSTURE_UNKNOWN', 'RESOLVED_EXTERNALLY') else record['action_taken']),
        'raw_action_taken': record['action_taken'], 'record_kind': record.get('record_kind', 'REMEDIATION'),
        'posture': record.get('posture'), 'resolution': record.get('resolution'),
        'evidence_verdict': status if evidence_record else None,
        'detail': record['detail'], 'audit_receipt': receipt,
        'message_id': outbox_id, 'schema_version': 2,
        'audit_state': 'VERIFIED_RETENTION' if receipt else 'PENDING_OR_UNKNOWN',
    }
    if payload['remediation_status'] not in ('FIXED', 'FAILED', 'SKIPPED_EXCEPTION', 'ESCALATED_FOR_REVIEW'):
        payload['remediation_status'] = None
    if evidence_record:
        payload['investigation'] = {key: evidence.get(key) for key in
            ('phase', 'coverage', 'coverage_reasons', 'window', 'signals', 'query_scope', 'interpretation')}
        payload['guidance'] = ('Review signal types and caller context; attempts and accepted flows do not prove compromise.'
            if status == 'ACTIVITY_OBSERVED' else 'Review coverage limitations and restore missing telemetry; absence of evidence is not proof of no activity.'
            if status == 'INCONCLUSIVE' else 'Interpret this assessment only within its recorded query scope.')

    # Build a compact, human-readable subject (max 100 chars).
    resource_short = record['resource_id'].split('/')[-1] if '/' in record.get('resource_id', '') else record.get('resource_id', '')
    control = record.get('misconfiguredService', '')
    if evidence_record:
        verdict_short = {'ACTIVITY_OBSERVED': 'ACTIVITY', 'INCONCLUSIVE': 'INCONCLUSIVE', 'CLEAR': 'CLEAR'}.get(status, status)
        subject = f'CSPM Investigation [{verdict_short}]: {control} — {resource_short}'
    else:
        action_short = record.get('action_taken', 'ALERT')
        subject = f'CSPM [{action_short}]: {control} — {resource_short}'
    subject = subject[:100]

    # Build the human-readable plain-text body for the SNS email.
    if evidence_record:
        body = _evidence_body(record, receipt)
    else:
        body = _remediation_body(record, receipt)

    return subject, payload, body


def deliver(store, job, s3, sns, audit_table, bucket, topic, retention_days):
    key = {'record_id': job['record_id']}
    token = str(uuid.uuid4())
    try:
        store.client.update_item(TableName=store.table, Key=store.encode(key),
            UpdateExpression='SET delivery_owner = :o, delivery_until = :u',
            ConditionExpression='pending_status = :p AND (attribute_not_exists(delivery_until) OR delivery_until < :n)',
            ExpressionAttributeValues=store.encode({':o': token, ':u': int(time.time()) + 240,
                                                    ':p': job.get('delivery_kind', 'AUDIT'), ':n': int(time.time())}))
    except ClientError as exc:
        if exc.response['Error']['Code'] == 'ConditionalCheckFailedException':
            return
        raise

    def checkpoint(**fields):
        names = {f'#k{i}': k for i, k in enumerate(fields)}
        values = {f':v{i}': v for i, v in enumerate(fields.values())}
        values[':owner'] = token
        store.client.update_item(TableName=store.table, Key=store.encode(key),
            UpdateExpression='SET ' + ', '.join(f'#k{i} = :v{i}' for i in range(len(fields))),
            ConditionExpression='delivery_owner = :owner', ExpressionAttributeNames=names,
            ExpressionAttributeValues=store.encode(values))

    # Re-read under lease; an eventually consistent GSI can return stale fields.
    job = store.get(job['record_id'])
    record = job['record']
    try:
        if job.get('delivery_kind') == 'NOTIFICATION':
            audit = store.get('OUTBOX#' + record['event_id'] + '#AUDIT') or {}
            if not job.get('sns_delivered'):
                subject, message, body = notification(record, audit.get('s3_receipt'), job['record_id'])
                accepted = sns.publish(TopicArn=topic, Subject=subject, Message=body)
                checkpoint(sns_delivered=True, sns_message_id=accepted.get('MessageId', ''),
                           accepted_at=datetime.now(timezone.utc).isoformat())
            checkpoint(pending_status='DELIVERED', delivery_until=0, last_error='')
            return
        receipt = job.get('s3_receipt')
        if not receipt:
            payload = json.dumps(record, sort_keys=True, default=wire).encode()
            retain_until = datetime.now(timezone.utc) + timedelta(days=retention_days)
            object_key = 'episodes/' + record['event_id'] + '.json'
            written = s3.put_object(Bucket=bucket, Key=object_key, Body=payload, ContentType='application/json',
                ContentMD5=base64.b64encode(hashlib.md5(payload).digest()).decode(),
                ObjectLockMode='GOVERNANCE', ObjectLockRetainUntilDate=retain_until)
            version = written.get('VersionId')
            if not version:
                raise RuntimeError('Missing protected S3 version ID')
            retention = s3.get_object_retention(Bucket=bucket, Key=object_key, VersionId=version)['Retention']
            if retention.get('Mode') != 'GOVERNANCE' or retention['RetainUntilDate'] < retain_until - timedelta(seconds=1):
                raise RuntimeError('Retention verification failed')
            receipt = {'bucket': bucket, 'key': object_key, 'version_id': version, 'sha256': hashlib.sha256(payload).hexdigest(),
                       'retain_until': retention['RetainUntilDate'].isoformat()}
            checkpoint(s3_receipt=receipt)
        if not job.get('dashboard_delivered'):
            audit_table.put_item(Item=dict(record, audit_receipt=receipt))
            checkpoint(dashboard_delivered=True)
        if not job.get('delivery_kind') and not job.get('sns_delivered'):
            subject, message, body = notification(record, receipt, job['record_id'])
            sns.publish(TopicArn=topic, Subject=subject, Message=body)
            checkpoint(sns_delivered=True)
        checkpoint(pending_status='DELIVERED', delivery_until=0, last_error='',
                   delivered_at=datetime.now(timezone.utc).isoformat())
    except Exception as exc:
        reason = exc.response['Error']['Code'] if isinstance(exc, ClientError) else type(exc).__name__
        # Supplement the full independent notice with a bounded health alert.
        if not job.get('health_notified'):
            try:
                sns.publish(TopicArn=topic, Subject='CSPM audit delivery blocked', Message='\n'.join([
                    f'Resource affected : {_resource_name(record.get("resource_id"))}',
                    f'Resource ARN      : {record.get("resource_id", "Unknown")}',
                    f'Actor             : {_source_actor(record)}',
                    f'Time (IST)        : {_fmt_time(_source_time(record))}',
                    f'Action Taken      : Audit delivery blocked ({reason})',
                ]))
                checkpoint(health_notified=True)
            except Exception:
                pass  # Original job remains pending and retries both delivery and health notification.
        checkpoint(attempts=int(job.get('attempts', 0)) + 1, due_at=int(time.time()) + 60,
                   delivery_until=0, last_error=reason)
        raise


def lambda_handler(event, context):
    store = Store(boto3.client('dynamodb'), os.environ['FINDINGS_TABLE'])
    args = {'TableName': store.table, 'IndexName': 'pending-work',
            'KeyConditionExpression': 'pending_status = :p AND due_at <= :n',
            'ExpressionAttributeValues': store.encode({':p': event.get('delivery_kind', 'AUDIT'), ':n': int(time.time())}), 'Limit': 25}
    count, failed = 0, 0
    while True:
        page = store.client.query(**args)
        for item in page.get('Items', []):
            if context and context.get_remaining_time_in_millis() < 15000:
                if failed:
                    raise RuntimeError(f'{failed} audit deliveries failed; retry work retained')
                return {'delivered': count, 'failed': failed, 'more_pending': True}
            job = {k: store.des.deserialize(v) for k, v in item.items()}
            try:
                deliver(store, job, boto3.client('s3'), boto3.client('sns'),
                        boto3.resource('dynamodb').Table(os.environ['AUDIT_TABLE_NAME']),
                        os.environ['AUDIT_BUCKET_NAME'], os.environ['SNS_TOPIC_ARN'], int(os.environ['RETENTION_DAYS']))
                count += 1
            except Exception:
                import logging
                logging.exception('Audit delivery failed for %s', job['record_id'])
                failed += 1
        if not page.get('LastEvaluatedKey'):
            break
        args['ExclusiveStartKey'] = page['LastEvaluatedKey']
    if failed:
        raise RuntimeError(f'{failed} audit deliveries failed; durable outbox retained')
    return {'delivered': count, 'failed': failed}
