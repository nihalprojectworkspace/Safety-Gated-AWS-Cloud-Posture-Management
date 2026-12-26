"""Lambda entry points. Event and scan candidates enter exactly the same engine."""
import json
import logging
import os
import uuid
import boto3
from .adapters import Adapter
from .engine import Engine
from .state import Store, Busy, now

log = logging.getLogger()
log.setLevel(logging.INFO)


def setup():
    region = os.environ['AWS_REGION']
    account = os.environ['ACCOUNT_ID']
    config = json.loads(os.environ['SAFETY_CONFIG'])
    clients = {name: boto3.client(name, region_name=region) for name in
               ('iam', 'secretsmanager')}
    adapter = Adapter(os.environ['POLICY_ID'], clients, config, account, region)
    return adapter, Store(boto3.client('dynamodb'), os.environ['FINDINGS_TABLE']), config


def source_context(event):
    d = event.get('detail') or {}
    identity = d.get('userIdentity') or {}
    return {'source': 'EVENT' if d else 'SCAN', 'event_name': d.get('eventName', 'SCAN'),
            'event_id': d.get('eventID', ''), 'event_time': d.get('eventTime', ''),
            'actor': (identity.get('arn') or identity.get('principalId') or
                      identity.get('invokedBy') or identity.get('userName') or 'scanner')}


def lambda_handler(event, context):
    if os.environ.get('REMEDIATION_ENABLED') == 'false':
        return {'disabled': True}
    adapter, store, config = setup()
    if event.get('recover_decisions'):
        from .recovery import recover
        return recover(adapter, store, config, context)
    if event.get('target'):
        # Only scanner/adapter roles can directly invoke this non-public function.
        log.info(json.dumps({'metric': 'candidate_handler_started', 'handler_started_at': now(),
            'target': event['target'].get('arn'), 'source_event_id': event.get('source', {}).get('event_id')}))
        try:
            return Engine(adapter, store, config).run(event['target'], event.get('source', source_context({})))
        except Busy:
            return {'action_taken': 'IN_PROGRESS', 'detail': 'Another invocation owns this episode'}
    if event.get('detail', {}).get('errorCode'):
        return {'ignored': 'Failed source API call'}
    if event.get('account', os.environ['ACCOUNT_ID']) != os.environ['ACCOUNT_ID']:
        raise ValueError('Unexpected source account')
    if event.get('region', os.environ['AWS_REGION']) != os.environ['AWS_REGION']:
        raise ValueError('Unexpected source Region')
    source = source_context(event)
    client = boto3.client('lambda')
    from .discovery import event_targets, scan_page
    if event.get('detail'):
        # Failed/deleted/unsupported shapes are left to the paginated periodic reconciliation.
        from botocore.exceptions import ClientError
        try:
            count = 0
            for target in event_targets(adapter, event):
                result = client.invoke(FunctionName=os.environ['SELF_FUNCTION_NAME'], InvocationType='Event',
                    Payload=json.dumps({'target':target,'source':source}).encode())
                if result['StatusCode'] != 202: raise RuntimeError('Candidate dispatch rejected')
                count += 1
            return {'dispatched':count,'fallback':'Periodic scan reconciles unsupported/deleted targets'}
        except ClientError as exc:
            if exc.response['Error']['Code'] not in ('NoSuchEntity','ResourceNotFoundException'): raise
            return {'fallback':'Periodic scan reconciles deleted resources'}
    return scan_page(adapter,store,client,os.environ['SELF_FUNCTION_NAME'],event,source,context)



def scan_handler(event, context):
    client = boto3.client('lambda')
    for name in json.loads(os.environ['ADAPTER_FUNCTIONS']):
        result = client.invoke(FunctionName=name, InvocationType='Event', Payload=json.dumps({'scan':True,'scan_id':str(uuid.uuid4())}).encode())
        if result['StatusCode'] != 202:
            raise RuntimeError('Scan dispatch was not accepted')
    return {'status': 'DISPATCHED', 'completed': False}
