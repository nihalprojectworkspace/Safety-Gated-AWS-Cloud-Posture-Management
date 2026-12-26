"""DynamoDB outbox -> SQS; send/ack races are tolerated by assessment CAS."""
import json
import os
import time
import boto3
from botocore.exceptions import ClientError
from cspm_common.state import Store


def dispatch(store, sqs, queue_url, job, current=None):
    current = int(time.time()) if current is None else current
    assessment = store.get(job['assessment_id'])
    if not assessment or assessment.get('terminal') or assessment['evidence_version'] != job['expected_version']:
        status = 'OBSOLETE'
    else:
        sqs.send_message(QueueUrl=queue_url, MessageBody=json.dumps({
            'assessment_id': job['assessment_id'], 'expected_version': int(job['expected_version'])}),
            DelaySeconds=min(900, max(0, int(job['not_before']) - current)))
        status = 'ENQUEUED'
    try:
        store.client.update_item(TableName=store.table, Key=store.encode({'record_id': job['record_id']}),
            UpdateExpression='SET pending_status = :s, delivered_at = :t',
            ConditionExpression='pending_status = :p',
            ExpressionAttributeValues=store.encode({':s': status, ':t': current, ':p': 'EVIDENCE_DISPATCH'}))
    except ClientError as exc:
        if exc.response['Error']['Code'] != 'ConditionalCheckFailedException':
            raise


def lambda_handler(event, context):
    store = Store(boto3.client('dynamodb'), os.environ['FINDINGS_TABLE'])
    args = {'TableName': store.table, 'IndexName': 'pending-work',
        'KeyConditionExpression': 'pending_status = :p AND due_at <= :n',
        'ExpressionAttributeValues': store.encode({':p': 'EVIDENCE_DISPATCH', ':n': int(time.time())}), 'Limit': 50}
    while True:
        page = store.client.query(**args)
        for raw in page.get('Items', []):
            if context.get_remaining_time_in_millis() < 10000:
                return {'more_pending': True}
            job = {k: store.des.deserialize(v) for k,v in raw.items()}
            dispatch(store, boto3.client('sqs'), os.environ['EVIDENCE_QUEUE_URL'], job)
        if not page.get('LastEvaluatedKey'):
            break
        args['ExclusiveStartKey'] = page['LastEvaluatedKey']
    return {'dispatched': True}
