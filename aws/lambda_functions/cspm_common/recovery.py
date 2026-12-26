"""Resume abandoned decisions through the ordinary source-independent engine."""
import time
from botocore.exceptions import ClientError
from .state import digest


def recover(adapter, store, config, context):
    from .engine import Engine
    args = {'TableName': store.table, 'IndexName': 'pending-work', 'Limit': 25,
        'KeyConditionExpression': 'pending_status = :p AND due_at <= :n',
        'ExpressionAttributeValues': store.encode({':p': 'DECISION_PENDING', ':n': int(time.time())})}
    count = 0
    while True:
        page = store.client.query(**args)
        for raw in page.get('Items', []):
            if context and context.get_remaining_time_in_millis() < 30000:
                return {'recovered': count, 'more_pending': True}
            job = {k: store.des.deserialize(v) for k, v in raw.items()}
            if job['policy_id'] != adapter.policy:
                continue
            current = store.get(job['record_id'])
            if not current or current.get('pending_status') != 'DECISION_PENDING':
                continue
            if current.get('due_at', 0) > time.time():
                continue  # The index can return an older due time.
            head = store.get('HEAD#' + digest([adapter.policy, current['target']['arn']]))
            if not head or head.get('owner') != current['owner'] or head.get('lease_until', 0) > time.time():
                continue
            result = Engine(adapter, store, config).run(current['target'], {'source': 'RECOVERY','event_name': 'LEASE_EXPIRED'})
            if (current.get('retry_reason') == 'UNUSED_KEY_CREATION_GRACE'
                    and result.get('record_kind') == 'OBSERVATION'):
                # An exclusion or unestablished read can return before acquiring
                # the episode. Retire only this old job; a new owner's job wins.
                try:
                    store.transact([store.put(dict(current, pending_status='DECISION_COMPLETE',
                        completion_reason='GRACE_RECHECK_REQUIRES_REVIEW'), 'owner = :o', {':o': current['owner']})])
                except ClientError as exc:
                    if exc.response['Error']['Code'] != 'TransactionCanceledException':
                        raise
            count += 1
        if not page.get('LastEvaluatedKey'):
            return {'recovered': count}
        args['ExclusiveStartKey'] = page['LastEvaluatedKey']
