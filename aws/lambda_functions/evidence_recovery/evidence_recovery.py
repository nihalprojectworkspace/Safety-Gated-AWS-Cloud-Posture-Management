"""Deadline watchdog and DLQ consumer share conditional terminalization."""
import json
import os
import time
import boto3
from cspm_common.state import Store
from evidence_common.repository import transition, timeout_result


def terminalize(store, assessment_id, version, reason):
    row = store.get(assessment_id)
    if not row or row.get('terminal') or row['evidence_version'] != version:
        return False
    return transition(store, row, timeout_result(row, reason))


def lambda_handler(event, context):
    store = Store(boto3.client('dynamodb'), os.environ['FINDINGS_TABLE'])
    if 'Records' in event:
        failed = []
        for record in event['Records']:
            try:
                body = json.loads(record['body'])
                terminalize(store, body['assessment_id'], body['expected_version'], 'QUEUE_RETRIES_EXHAUSTED')
            except Exception:
                failed.append({'itemIdentifier': record['messageId']})
        return {'batchItemFailures': failed}
    args = {'TableName': store.table, 'IndexName': 'pending-work',
        'KeyConditionExpression': 'pending_status = :p AND due_at <= :n',
        'ExpressionAttributeValues': store.encode({':p': 'EVIDENCE_PENDING', ':n': int(time.time())}), 'Limit': 50}
    while True:
        page = store.client.query(**args)
        for raw in page.get('Items', []):
            if context.get_remaining_time_in_millis() < 10000:
                return {'more_pending': True}
            row = {k: store.des.deserialize(v) for k,v in raw.items()}
            terminalize(store, row['record_id'], row['evidence_version'], 'WATCHDOG_DEADLINE_EXCEEDED')
        if not page.get('LastEvaluatedKey'):
            break
        args['ExclusiveStartKey'] = page['LastEvaluatedKey']
    return {'checked': True}
