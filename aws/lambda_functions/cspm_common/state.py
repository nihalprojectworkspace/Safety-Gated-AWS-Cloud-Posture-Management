"""Transactional episode ownership and durable audit delivery intent."""
import hashlib
import json
import time
import uuid
import os
import re
import logging
from datetime import datetime, timezone
from boto3.dynamodb.types import TypeSerializer, TypeDeserializer
from botocore.exceptions import ClientError


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str, separators=(',', ':')).encode()).hexdigest()


class Busy(Exception):
    pass


class Store:
    def __init__(self, client, table):
        self.client, self.table = client, table
        self.ser, self.des = TypeSerializer(), TypeDeserializer()

    def encode(self, item):
        return {k: self.ser.serialize(v) for k, v in item.items()}

    def get(self, key):
        item = self.client.get_item(TableName=self.table, Key=self.encode({'record_id': key}),
                                    ConsistentRead=True).get('Item')
        return {k: self.des.deserialize(v) for k, v in item.items()} if item else None

    def put(self, item, condition, values=None):
        result = {'TableName': self.table, 'Item': self.encode(item), 'ConditionExpression': condition}
        if re.search(r'\bowner\b', condition):
            result['ConditionExpression'] = re.sub(r'\bowner\b', '#owner', condition)
            result['ExpressionAttributeNames'] = {'#owner': 'owner'}
        if values:
            result['ExpressionAttributeValues'] = self.encode(values)
        return {'Put': result}

    def transact(self, operations):
        self.client.transact_write_items(TransactItems=operations)

    def baseline(self, policy, resource):
        row = self.get('BASELINE#' + digest([policy, resource]))
        return row.get('baseline') if row else None

    def save_baseline(self, baseline):
        """Latest safe observation only; an older concurrent reader cannot replace it."""
        key = 'BASELINE#' + digest([baseline['policy_id'], baseline['resource_arn']])
        for _ in range(4):
            old = self.get(key)
            if old and old['baseline']['observed_at'] >= baseline['observed_at']:
                return
            version = int(old.get('baseline_version', 0)) if old else 0
            row = {'record_id': key, 'baseline': baseline, 'baseline_version': version+1}
            try:
                self.transact([self.put(row, 'baseline_version = :v' if old else 'attribute_not_exists(record_id)',
                                       {':v': version} if old else None)])
                return
            except ClientError as exc:
                if exc.response['Error']['Code'] != 'TransactionCanceledException':
                    raise
        raise Busy('Concurrent baseline update; retry')

    def observe(self, policy, resource, candidate, posture, reason, decision=None):
        """Unestablished posture is not an exposure episode. Deduplicate within a day."""
        from .delivery import operations
        event_id = 'observation#' + digest([policy, resource, candidate.get('event_id') or
            int(time.time()) // 86400, candidate.get('policy_digest'), posture, reason])
        record = {'record_id': 'OBSERVATION#' + event_id, 'event_id': event_id,
            'schema_version': 2, 'record_kind': 'OBSERVATION', 'posture': posture,
            'timestamp': now(), 'action_taken': decision or ('POSTURE_UNKNOWN' if posture == 'UNKNOWN' else 'SKIPPED_EXCEPTION'),
            'remediation_status': None, 'misconfiguredService': policy, 'resource_id': resource,
            'detail': reason, 'source': candidate, 'policy_digest': candidate.get('policy_digest'),
            'review_required': posture == 'UNKNOWN' or decision == 'ESCALATED_FOR_REVIEW',
            'listing_partition': 'OBSERVATIONS', 'listing_sort': now() + '#' + event_id,
            'expires_at': int(time.time()) + 30*86400}
        head = self.get('HEAD#' + digest([policy, resource]))
        if head and head.get('open_episode_id'):
            record['episode_id'] = head['open_episode_id']
        try:
            self.transact([self.put(record, 'attribute_not_exists(record_id)')] + operations(self, record))
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'TransactionCanceledException' or not self.get(record['record_id']):
                raise
        return record

    def provenance(self, episode_id, candidate):
        """CAS only provenance fields, never a stale replacement of the episode."""
        for _ in range(4):
            row = self.get('EPISODE#' + episode_id)
            if not row:
                return
            version = int(row.get('provenance_version', 0))
            ids = row.get('source_event_ids', [])
            event_id = candidate.get('event_id')
            if event_id and event_id not in ids:
                ids = (ids + [event_id])[-20:]
            source = candidate.get('source', 'SCAN')
            try:
                self.client.update_item(TableName=self.table, Key=self.encode({'record_id': row['record_id']}),
                    UpdateExpression='SET detection_sources = :s, source_event_ids = :e, provenance_version = :v, last_seen_at = :t' +
                        (', scanner_last_seen_at = :t' if source == 'SCAN' else ''),
                    ConditionExpression='attribute_exists(record_id) AND (provenance_version = :old OR attribute_not_exists(provenance_version))',
                    ExpressionAttributeValues=self.encode({':s': sorted(set(row.get('detection_sources', []) + [source])),
                        ':e': ids, ':v': version+1, ':old': version, ':t': now()}))
                return
            except ClientError as exc:
                if exc.response['Error']['Code'] != 'ConditionalCheckFailedException':
                    raise
        raise Busy('Concurrent provenance update; retry')

    def acquire(self, policy, resource, candidate, violation):
        head_id = 'HEAD#' + digest([policy, resource])
        for _ in range(4):
            head = self.get(head_id)
            if head and head.get('lease_until', 0) > int(time.time()):
                self.provenance(head['open_episode_id'], candidate)
                raise Busy('Episode owned by another invocation')
            if not violation and (not head or not head.get('open_episode_id')):
                return None
            version = int(head.get('head_version', 0)) if head else 0
            generation = int(head.get('generation', 0)) if head else 0
            episode_id = head.get('open_episode_id') if head else None
            old = self.get('EPISODE#' + episode_id) if episode_id else None
            retry = bool(old and old.get('retry_eligible') and not old.get('mutation_started') and
                         old.get('action_taken') == 'FAILED' and old.get('rejected_writes',0) < 3)
            if retry and old.get('retry_not_before',0) > int(time.time()):
                self.provenance(old['episode_id'], candidate)
                return None
            source_key = 'SOURCE#' + digest([policy, resource, candidate['event_id']]) if candidate.get('event_id') else None
            observed = self.get(source_key) if source_key else None
            if not retry and observed and candidate.get('state_digest') == observed.get('state_digest') and candidate.get('policy_digest') == observed.get('policy_digest'):
                self.provenance(observed['episode_id'], candidate)
                return None
            if old and old.get('revision', 0) and candidate.get('state_digest'):
                same_state = candidate['state_digest'] == old.get('candidate', {}).get('state_digest')
                same_policy = candidate.get('policy_digest') == old.get('policy_digest')
                repeat = candidate.get('event_id') and candidate['event_id'] in old.get('source_event_ids', [])
                recent = int(time.time()) - int(old.get('decision_at', 0)) < 21600
                if not retry and same_state and same_policy and (repeat or recent) and candidate.get('source') != 'RECOVERY':
                    self.provenance(old['episode_id'], candidate)
                    if source_key:
                        self.transact([self.put({'record_id':source_key,'episode_id':old['episode_id'],
                            'event_id':candidate['event_id'],'observed_at':now(),
                            'state_digest':candidate['state_digest'],'policy_digest':candidate.get('policy_digest'),
                            'expires_at':int(time.time())+30*86400},'attribute_not_exists(record_id) OR attribute_exists(record_id)')])
                    return None

            if not episode_id:
                generation += 1
                episode_id = digest([policy, resource, generation])
            token = str(uuid.uuid4())
            new_head = {'record_id': head_id, 'head_version': version + 1,
                        'generation': generation, 'open_episode_id': episode_id,
                        'owner': token, 'lease_until': int(time.time()) + 240}
            episode = dict(old) if old else {'record_id': 'EPISODE#' + episode_id, 'episode_id': episode_id,
                             'finding_id': digest([policy, resource]),
                             'policy_id': policy, 'resource_arn': resource, 'created_at': now(),
                             'revision': 0, 'window_start_known': False}
            episode.pop('grace_retry_due_at', None)
            episode.pop('grace_retry_reason', None)
            # Delivery is independently owned by OUTBOX; never duplicate its mutable fields.
            episode.pop('audit_receipt', None)
            episode.pop('audit_status', None)
            episode['policy_snapshot'] = candidate.get('policy_snapshot', {})
            episode['schema_version'] = 2
            episode['policy_digest'] = candidate.get('policy_digest')
            episode['posture'] = 'VIOLATING' if violation else 'COMPLIANT'
            if violation and candidate.get('evidence_context'):
                episode['evidence_context'] = candidate['evidence_context']
            # Keep only bounded, non-secret source metadata.
            episode = dict(episode, candidate=candidate, owner=token, updated_at=now())
            episode.setdefault('state', 'OPEN')
            episode['policy_state'] = policy + '#' + episode['state']
            episode['listing_partition'] = 'EPISODES'
            episode['listing_sort'] = episode['updated_at'] + '#' + episode_id
            episode['detection_sources'] = sorted(set(episode.get('detection_sources', []) + [candidate.get('source', 'SCAN')]))
            event_ids = episode.get('source_event_ids', [])
            if candidate.get('event_id') and candidate['event_id'] not in event_ids:
                event_ids = (event_ids + [candidate['event_id']])[-20:]
            episode['source_event_ids'] = event_ids
            episode['provenance_version'] = int(episode.get('provenance_version', 0)) + 1
            episode['decision_job_id'] = 'DECISION#' + episode_id
            job = {'record_id': episode['decision_job_id'], 'episode_id': episode_id,
                   'pending_status': 'DECISION_PENDING', 'due_at': new_head['lease_until'],
                   'owner': token, 'policy_id': policy, 'target': candidate['target']}
            condition = 'head_version = :v' if head else 'attribute_not_exists(record_id)'
            ops = [self.put(new_head, condition, {':v': version} if head else None),
                   self.put(episode, 'provenance_version = :pv' if old and 'provenance_version' in old else
                            ('attribute_not_exists(provenance_version)' if old else 'attribute_not_exists(record_id)'),
                            {':pv': episode['provenance_version']-1} if old and 'provenance_version' in old else None),
                   self.put(job, 'attribute_not_exists(record_id) OR attribute_exists(record_id)')]
            try:
                self.transact(ops)
                return new_head, episode
            except ClientError as exc:
                if exc.response['Error']['Code'] != 'TransactionCanceledException':
                    raise
        raise Busy('Concurrent episode change; retry')

    def applying(self, claim, snapshot_hash):
        head, original = claim
        episode = dict(original)
        self.refresh_provenance(episode)
        episode.update(mutation_started=True, precondition_hash=snapshot_hash, updated_at=now())
        self.transact([
            self.put(head, 'owner = :o', {':o': head['owner']}),
            self.put(episode, 'owner = :o AND provenance_version = :pv', {':o': head['owner'], ':pv': episode['provenance_version']})])
        original.update(episode)

    def refresh_provenance(self, episode):
        current = self.get(episode['record_id']) or {}
        for key in ('detection_sources', 'source_event_ids', 'provenance_version', 'last_seen_at', 'scanner_last_seen_at'):
            if key in current:
                episode[key] = current[key]

    def finish(self, claim, outcome, reason, resolved=False, resolution='UNKNOWN', receipt=None, _provenance_retries=0):
        head, original = claim
        episode = dict(original)
        self.refresh_provenance(episode)
        revision = int(episode['revision']) + 1
        episode.update(revision=revision, action_taken=outcome, detail=reason,
                       resolution=resolution, updated_at=now(), decision_at=int(time.time()),
                       mutation_started=episode.get('mutation_started', False) and not resolved,
                       state='CLOSED' if resolved else 'OPEN',
                       receipt=receipt or {})
        episode.update(schema_version=2, raw_action_taken=outcome,
            record_kind='RESOLUTION' if resolution == 'EXTERNAL' else 'REMEDIATION',
            remediation_status=None if resolution == 'EXTERNAL' else outcome)
        if outcome != 'FAILED' or episode.get('mutation_started'):
            episode['retry_eligible'] = False
        episode.pop('grace_retry_due_at', None)
        episode.pop('grace_retry_reason', None)
        episode['policy_state'] = episode['policy_id'] + '#' + episode['state']
        episode['listing_partition'] = 'EPISODES'
        episode['listing_sort'] = episode['updated_at'] + '#' + episode['episode_id']
        if resolved:
            episode['window_end'] = now()
        event_id = episode['episode_id'] + '#' + str(revision)
        record = {'event_id': event_id, 'episode_id': episode['episode_id'], 'revision': revision,
                  'episode_record_id': episode['record_id'],
                  'assessment_id': f"ASSESSMENT#{episode['episode_id']}#{revision}",
                  'source_event_ids': episode.get('source_event_ids', []),
                  'policy_digest': episode.get('policy_digest'), 'policy_snapshot': episode.get('policy_snapshot', {}),
                  'posture': episode.get('posture'), 'finding_id': episode['finding_id'], 'detection_sources': episode['detection_sources'],
                  'misconfiguredService': episode['policy_id'], 'resource_id': episode['resource_arn'],
                  'trigger_event_name': episode['candidate'].get('event_name', 'SCAN'),
                  'actor_arn': episode['candidate'].get('actor', 'scanner'),
                  'timestamp': episode['updated_at'], 'action_taken': outcome, 'detail': reason,
                  'resolution': resolution, 'receipt': receipt or {}, 'source': episode['candidate']}
        record.update(before_image=episode.get('before_image'), write_state=episode.get('write_state'))
        record.update(schema_version=2, record_kind='RESOLUTION' if resolution == 'EXTERNAL' else 'REMEDIATION',
                      remediation_status=None if resolution == 'EXTERNAL' else outcome)
        released = dict(head, lease_until=0, head_version=head['head_version'] + 1)
        if resolved:
            released['open_episode_id'] = ''
        from evidence_common.repository import assessment_items
        excluded = outcome in ('SKIPPED_EXCEPTION', 'POSTURE_UNKNOWN') or reason.startswith(('Never-touch', 'Approved resource exception'))
        evidence_ops = assessment_items(self, episode, excluded, int(os.environ.get('EVIDENCE_DEADLINE_SECONDS', '7200')))
        record['assessment_id'] = episode['latest_assessment_id']
        from .delivery import operations
        evidence_ops += operations(self, record)
        if episode.get('decision_job_id'):
            evidence_ops.append(self.put({'record_id': episode['decision_job_id'], 'episode_id': episode['episode_id'],
                'owner': head['owner'], 'pending_status': 'DECISION_PENDING' if episode.get('retry_eligible') else 'DECISION_COMPLETE',
                'due_at': episode.get('retry_not_before', 0), 'policy_id':episode['policy_id'], 'target':episode['candidate']['target'],
                'retry_reason': 'DECISION_RECOVERY',
                'completed_at': now()},
                'owner = :o', {':o': head['owner']}))
        candidate = episode['candidate']
        if candidate.get('event_id') and candidate.get('state_digest'):
            evidence_ops.append(self.put({'record_id':'SOURCE#'+digest([episode['policy_id'],episode['resource_arn'],candidate['event_id']]),
                'episode_id':episode['episode_id'],'event_id':candidate['event_id'],'observed_at':now(),
                'state_digest':candidate['state_digest'],'policy_digest':candidate.get('policy_digest'),
                'expires_at':int(time.time())+30*86400},'attribute_not_exists(record_id) OR attribute_exists(record_id)'))
        try:
            self.transact([self.put(released, 'owner = :o', {':o': head['owner']}),
                           self.put(episode, 'owner = :o AND provenance_version = :pv',
                                    {':o': head['owner'], ':pv': episode['provenance_version']})] + evidence_ops)
        except ClientError as exc:
            # A competing observation may update provenance after our refresh.
            # Retry only the DynamoDB finalization, NEVER the AWS repair call.
            if (exc.response['Error']['Code'] != 'TransactionCanceledException'
                    or _provenance_retries >= 4):
                raise
            live_head = self.get(head['record_id'])
            live = self.get(original['record_id'])
            if (not live_head or live_head.get('owner') != head['owner']
                    or not live or live.get('owner') != head['owner']
                    or int(live.get('provenance_version', 0)) == int(episode['provenance_version'])):
                raise
            return self.finish(claim, outcome, reason, resolved, resolution, receipt,
                               _provenance_retries=_provenance_retries + 1)
        original.update(episode)
        logging.getLogger().info(json.dumps({'metric': 'durable_result_ack', 'episode_id': episode['episode_id'],
            'revision': revision, 'assessment_id': record['assessment_id'], 'durable_result_ack_at': now()}))
        return record
