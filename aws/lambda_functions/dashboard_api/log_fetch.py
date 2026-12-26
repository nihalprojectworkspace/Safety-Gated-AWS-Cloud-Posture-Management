import base64
import hashlib
import hmac
import json
import logging
import os
import time
import re
from urllib.parse import parse_qs
from decimal import Decimal
import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)
table = boto3.resource('dynamodb').Table(os.environ['AUDIT_TABLE_NAME'])
findings = boto3.resource('dynamodb').Table(os.environ['FINDINGS_TABLE']) if os.environ.get('FINDINGS_TABLE') else None
SECRET = os.environ['API_SIGNING_SECRET']
HEADERS = {'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store'}


def reply(status, body):
    def encode(value):
        if isinstance(value, Decimal):
            return int(value) if value == value.to_integral() else float(value)
        raise TypeError('Unsupported JSON value')
    return {'statusCode': status, 'headers': HEADERS,
            'body': json.dumps(body, default=encode)}



def select(record, keys):
    return {key: record.get(key) for key in keys}


def delivery_view(event_id, audits, jobs):
    job, audit = jobs.get(event_id+'#AUDIT', jobs.get(event_id, {})), audits.get(event_id, {})
    notice = jobs.get(event_id+'#NOTIFICATION', {})
    receipt = job.get('s3_receipt') or audit.get('audit_receipt') or {}
    return {'event_id': event_id, 'outbox_record_id': job.get('record_id', 'OUTBOX#'+event_id+'#AUDIT'),
            'status': job.get('pending_status', 'ARCHIVED' if receipt else 'UNKNOWN'),
            'worm_receipt': receipt, 'sns_delivered': notice.get('sns_delivered', job.get('sns_delivered')),
            'notification_status': notice.get('pending_status', 'ACCEPTED' if job.get('sns_delivered') else 'UNKNOWN'),
            'notification_error': notice.get('last_error'), 'notification_attempts': notice.get('attempts'),
            'last_error': job.get('last_error', ''), 'attempts': job.get('attempts', 0)}


def episode_view(row, assessments, audits, jobs):
    episode_id = row['episode_id']
    history = []
    for assessment in sorted(assessments, key=lambda a: a['assessment_revision']):
        entry = select(assessment, ('record_id', 'status', 'phase', 'terminal', 'coverage',
            'coverage_reasons', 'window', 'signals', 'assessment_revision', 'evidence_version',
            'interpretation', 'supersedes', 'created_at', 'updated_at', 'analysis_attempts', 'policy_digest', 'policy_basis',
            'not_before', 'verdict_deadline', 'query_scope', 'remediation_revision'))
        entry.update(select(assessment, ('correction_reason', 'requester', 'original_window')))
        entry.update(select(assessment, ('onset_status', 'onset_basis', 'onset_lower_bound',
            'activity_telemetry_coverage', 'query_health', 'delivery_assurance', 'activity_status',
            'authorization_attribution', 'negative_evidence_scope')))
        event_id = f"evidence#{episode_id}#{assessment['assessment_revision']}"
        entry['audit'] = delivery_view(event_id, audits, jobs)
        if assessment.get('status') == 'NOT_APPLICABLE':
            entry['audit']['status'] = 'NOT_APPLICABLE'
        elif not assessment.get('terminal') and entry['audit']['status'] == 'UNKNOWN':
            entry['audit']['status'] = 'AWAITING_ASSESSMENT'
        history.append(entry)
    observed_revisions = [a['assessment_revision'] for a in history if a.get('status') == 'ACTIVITY_OBSERVED']
    evidence = history[-1] if history else {'status': 'NOT_ASSESSED', 'signals': []}
    decisions = {}
    for record in list(audits.values()) + [job.get('record', {}) for job in jobs.values()]:
        if record.get('episode_id') != episode_id or record.get('record_kind') in ('EVIDENCE', 'OBSERVATION'):
            continue
        event_id = record.get('event_id')
        if not event_id:
            continue
        decisions[event_id] = dict(select(record, ('event_id', 'revision', 'timestamp', 'action_taken',
            'detail', 'resolution', 'trigger_event_name', 'actor_arn', 'assessment_id', 'source_event_ids', 'receipt', 'before_image', 'write_state')), audit=delivery_view(event_id, audits, jobs))
    source = row.get('candidate', {})
    counts = {}
    for signal in evidence.get('signals') or []:
        kind = signal.get('signal', 'UNKNOWN')
        counts[kind] = counts.get(kind, 0)+1
    outcome = outcome_view(row)
    return {**outcome, 'event_id': episode_id, 'episode_id': episode_id, 'episode_record_id': row['record_id'],
        'finding_id': row.get('finding_id'), 'detection_sources': row.get('detection_sources', []),
        'source_event_ids': row.get('source_event_ids', []), 'detected_at': row.get('created_at'),
        'timestamp': row['updated_at'], 'misconfiguredService': row['policy_id'],
        'resource_id': row['resource_arn'], 'trigger_event_name': source.get('event_name', 'SCAN'),
        'actor_arn': source.get('actor', 'scanner'), 'action_taken': row.get('action_taken', 'PENDING'),
        'detail': row.get('detail', 'Decision pending'), 'audit_status': delivery_view(f"{episode_id}#{row['revision']}", audits, jobs)['status'],
        'resolution': row.get('resolution', 'UNKNOWN'), 'revision': row['revision'],
        'episode_activity': {'observed': bool(observed_revisions), 'assessment_revisions': observed_revisions,
            'interpretation': 'Activity observed in these historical assessments; inspect each window and policy scope.'},
        'evidence': evidence, 'investigation_history': history, 'activity_summary': counts,
        'remediation_history': sorted(decisions.values(), key=lambda d: d.get('revision') or 0),
        'remediation_audit': delivery_view(f"{episode_id}#{row['revision']}", audits, jobs)}


def outcome_view(row):
    raw = row.get('action_taken')
    kind = row.get('record_kind', 'REMEDIATION')
    if raw == 'POSTURE_UNKNOWN': kind = 'OBSERVATION'
    if raw == 'RESOLVED_EXTERNALLY' or row.get('resolution') == 'EXTERNAL': kind = 'RESOLUTION'
    return {'schema_version': 2, 'raw_action_taken': raw, 'record_kind': kind,
        'remediation_status': raw if kind == 'REMEDIATION' and raw in
            ('FIXED', 'FAILED', 'SKIPPED_EXCEPTION', 'ESCALATED_FOR_REVIEW') else None,
        'posture': row.get('posture', 'UNKNOWN' if raw == 'POSTURE_UNKNOWN' else None)}


def latest_assessment_id(episode):
    pointer = findings.get_item(Key={'record_id': 'ASSESSMENT_HEAD#'+episode['episode_id']}, ConsistentRead=True).get('Item')
    return pointer['assessment_id'] if pointer else f"ASSESSMENT#{episode['episode_id']}#{episode['revision']}"


def job_key(entry):
    return entry['record']['event_id'] + ('#'+entry['delivery_kind'] if entry.get('delivery_kind') else '')


def health_response(params):
    """Bounded indexed pages. Counts are page deltas, never implied global totals."""
    state = cursor_key(params.get('cursor', [''])[0], '/health') or {}
    counts = dict.fromkeys(('audit_pending', 'audit_retrying', 'notification_pending', 'notification_retrying',
                            'evidence_pending', 'evidence_overdue', 'decision_pending'), 0)
    jobs, errors = [], []
    current = int(time.time())
    for status in ('AUDIT', 'NOTIFICATION', 'EVIDENCE_PENDING', 'DECISION_PENDING'):
        if state.get(status) == 'DONE': continue
        args = {'IndexName': 'pending-work', 'Limit': 100, 'KeyConditionExpression': 'pending_status = :p',
                'ExpressionAttributeValues': {':p': status}}
        if state.get(status): args['ExclusiveStartKey'] = state[status]
        try:
            page = findings.query(**args)
            for job in page.get('Items', []):
                if status == 'EVIDENCE_PENDING':
                    category = 'evidence_overdue' if job['verdict_deadline'] <= current else 'evidence_pending'
                elif status == 'DECISION_PENDING': category = 'decision_pending'
                else:
                    category = ('audit' if status == 'AUDIT' else 'notification') + ('_retrying' if job.get('last_error') else '_pending')
                counts[category] += 1
                jobs.append(dict(select(job, ('record_id', 'episode_id', 'attempts', 'last_error', 'due_at',
                    'verdict_deadline', 's3_receipt', 'pending_status')), category=category))
            state[status] = page.get('LastEvaluatedKey') or 'DONE'
        except ClientError:
            errors.append(status + '_QUERY_FAILED')
    complete = not errors and all(value == 'DONE' for value in state.values()) and len(state) == 4
    return reply(200, {'counts': counts, 'jobs': jobs, 'scope': 'Deployment pending-work index; eventually consistent',
        'count_scope': 'PAGE_DELTA', 'generated_at': current, 'complete': complete, 'errors': errors,
        'next_cursor': None if complete else cursor_token(state, '/health')})


def login_limit(params):
    """HMAC-authenticated Worker calls only; DynamoDB atomic fixed-window counters."""
    client=params.get('client',[''])[0]
    if not re.fullmatch('[a-f0-9]{64}', client): return reply(400, {'error':'Invalid client key'})
    window=int(time.time())//60
    for identity,limit in ((client,5),('GLOBAL',100)):
        try:
            findings.update_item(Key={'record_id':f'AUTH_RATE#{identity}#{window}'},
                UpdateExpression='SET expires_at = :ttl ADD attempts :one',
                ConditionExpression='attribute_not_exists(attempts) OR attempts < :limit',
                ExpressionAttributeValues={':ttl':(window+2)*60, ':one':1, ':limit':limit})
        except ClientError as exc:
            if exc.response['Error']['Code']=='ConditionalCheckFailedException':
                return reply(429, {'error':'Too many attempts'})
            return reply(503, {'error':'Authentication unavailable'})
    return reply(200, {'allowed':True})


def cursor_token(key, scope):
    if not key: return None
    payload=base64.urlsafe_b64encode(json.dumps({'key':key,'scope':scope},default=int).encode()).decode().rstrip('=')
    signature=hmac.new(SECRET.encode(),payload.encode(),hashlib.sha256).hexdigest()
    return payload+'.'+signature


def cursor_key(token, scope):
    if not token: return None
    if len(token)>8192: raise ValueError('Cursor too long')
    payload,signature=token.rsplit('.',1)
    if not hmac.compare_digest(signature,hmac.new(SECRET.encode(),payload.encode(),hashlib.sha256).hexdigest()): raise ValueError('Invalid cursor')
    decoded=json.loads(base64.urlsafe_b64decode(payload+'='*(-len(payload)%4)))
    if decoded['scope']!=scope: raise ValueError('Wrong cursor scope')
    return decoded['key']


def indexed_response(path, params):
    if path == '/login-limit': return login_limit(params)
    if path == '/health': return health_response(params)
    episode_id=params.get('id',[''])[0]
    scope=path+':'+episode_id
    args={'Limit':20 if path=='/findings' else 25}
    key=cursor_key(params.get('cursor',[''])[0],scope)
    if key: args['ExclusiveStartKey']=key
    if path in ('/findings', '/observations'):
        args.update(IndexName='findings-list',KeyConditionExpression='listing_partition = :p',
                    ExpressionAttributeValues={':p':'OBSERVATIONS' if path == '/observations' else 'EPISODES'},ScanIndexForward=False)
        page=findings.query(**args); rows=[]
        for episode in page.get('Items',[]):
            if path == '/observations':
                rows.append(dict(episode, **outcome_view(episode)))
                continue
            assessment=findings.get_item(Key={'record_id':latest_assessment_id(episode)},ConsistentRead=True).get('Item')
            row=episode_view(episode,[assessment] if assessment else [],{}, {})
            positive=findings.get_item(Key={'record_id':'ACTIVITY#'+episode['episode_id']},ConsistentRead=True).get('Item')
            if positive: row['episode_activity']={'observed':True,'assessment_revisions':[positive['assessment_revision']], 'interpretation':'Historical activity recorded; inspect its assessment scope.'}
            row['details_loaded']=False
            rows.append(row)
        return reply(200,{'items':rows,'next_cursor':cursor_token(page.get('LastEvaluatedKey'),scope)})
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,128}',episode_id): return reply(400,{'error':'Invalid episode ID'})
    episode=findings.get_item(Key={'record_id':'EPISODE#'+episode_id},ConsistentRead=True).get('Item')
    if not episode: return reply(404,{'error':'Episode not found'})
    args.update(IndexName='episode-records',KeyConditionExpression='episode_id = :p',ExpressionAttributeValues={':p':episode_id})
    page=findings.query(**args); assessments=[];jobs={}
    for entry in page.get('Items',[]):
        if entry['record_id'].startswith('ASSESSMENT#'): assessments.append(entry)
        elif entry['record_id'].startswith('OUTBOX#'): jobs[job_key(entry)]=entry
    latest_id=latest_assessment_id(episode)
    if not any(row['record_id']==latest_id for row in assessments):
        latest=findings.get_item(Key={'record_id':latest_id},ConsistentRead=True).get('Item')
        if latest: assessments.append(latest)
    event_ids = {job['record']['event_id'] for job in jobs.values()}
    event_ids.add(f"{episode_id}#{episode['revision']}")
    event_ids.update(f"evidence#{episode_id}#{a['assessment_revision']}" for a in assessments)
    for event_id in event_ids:
        for suffix in ('#AUDIT', '#NOTIFICATION', ''):
            job = findings.get_item(Key={'record_id':'OUTBOX#'+event_id+suffix}, ConsistentRead=True).get('Item')
            if job: jobs[job_key(job)] = job
    row=episode_view(episode,assessments,{},jobs)
    row['audit_deliveries'] = {job['record']['event_id']:delivery_view(job['record']['event_id'],{},jobs) for job in jobs.values()}
    positive=findings.get_item(Key={'record_id':'ACTIVITY#'+episode_id},ConsistentRead=True).get('Item')
    if positive: row['episode_activity']={'observed':True,'assessment_revisions':[positive['assessment_revision']]}
    return reply(200,{'item':row,'records':page.get('Count',len(page.get('Items',[]))),
                      'next_cursor':cursor_token(page.get('LastEvaluatedKey'),scope)})


def lambda_handler(event, context):
    method = event.get('requestContext', {}).get('http', {}).get('method', 'GET')
    if method != 'GET':
        return reply(405, {'error': 'Method not allowed'})
    headers = {key.lower(): value for key, value in (event.get('headers') or {}).items()}
    timestamp = headers.get('x-cspm-timestamp', '')
    signature = headers.get('x-cspm-signature', '')
    path = event.get('rawPath', '/')
    if path not in ('/', '/findings', '/episode', '/health', '/observations', '/login-limit'):
        return reply(404, {'error': 'Not found'})
    try:
        valid_time = timestamp.isdigit() and abs(time.time() - int(timestamp)) <= 60
        expected = base64.urlsafe_b64encode(hmac.new(SECRET.encode(), ('GET\n' + path + ('?' + event['rawQueryString'] if event.get('rawQueryString') else '') + '\n' + timestamp).encode(), hashlib.sha256).digest()).rstrip(b'=').decode()
        if not valid_time or not hmac.compare_digest(signature, expected):
            return reply(401, {'error': 'Unauthorized'})
    except (ValueError, TypeError):
        return reply(401, {'error': 'Unauthorized'})

    try:
        if path != '/':
            try:
                return indexed_response(path, parse_qs(event['rawQueryString'], strict_parsing=True) if event.get('rawQueryString') else {})
            except (ValueError, KeyError, TypeError):
                return reply(400, {'error':'Invalid query or cursor'})
        # Bounded compatibility route; the deployed Worker uses indexed endpoints.
        # Suitable for the small college demo; query a timestamp index at scale.
        items = []
        scan_args = {'Limit':100}
        while True:
            response = table.scan(**scan_args)
            items.extend(response.get('Items', []))
            key = response.get('LastEvaluatedKey')
            if not key:
                break
            break  # Compatibility route is intentionally bounded to one page.
        items.sort(key=lambda record: record.get('timestamp', ''), reverse=True)
        if findings is not None:
            args, episodes, assessments, jobs = {'Limit':100}, [], {}, {}
            audits = {record['event_id']: record for record in items if record.get('event_id')}
            while True:
                page = findings.scan(**args)
                for row in page.get('Items', []):
                    key = row.get('record_id', '')
                    if key.startswith('EPISODE#'):
                        episodes.append(row)
                    elif key.startswith('ASSESSMENT#'):
                        assessments.setdefault(row['episode_id'], []).append(row)
                    elif key.startswith('OUTBOX#') and row.get('record', {}).get('event_id'):
                        jobs[job_key(row)] = row
                if not page.get('LastEvaluatedKey'):
                    break
                break  # Use /episode and its cursor for complete history.
            known = {row['episode_id'] for row in episodes}
            items = [row for row in items if row.get('episode_id') not in known and row.get('record_kind') != 'EVIDENCE']
            items.extend(episode_view(row, assessments.get(row['episode_id'], []), audits, jobs) for row in episodes)
            # New investigation activity brings an older episode back into the latest view.
            items.sort(key=lambda row: max(row.get('timestamp', ''),
                max((a.get('updated_at') or a.get('created_at') or '' for a in row.get('investigation_history', [])), default='')), reverse=True)
        return reply(200, [dict(row, **outcome_view(row)) for row in items[:100]])
    except ClientError:
        logger.exception('Failed to read audit log')
        return reply(500, {'error': 'Could not retrieve audit log'})
