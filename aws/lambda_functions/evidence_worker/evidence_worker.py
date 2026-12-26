"""SQS worker; partial-batch failures separate service faults from analysis retries."""
import json
import logging
import os
import time
import boto3
from botocore.config import Config
from cspm_common.state import Store
from evidence_common.backends import Backends
from evidence_common.model import verdict
from evidence_common.repository import transition, timeout_result
from iam_investigation.key_evidence import investigate as iam
from role_trust_investigation.role_evidence import investigate as role
from secrets_manager_investigation.secret_evidence import investigate as secret

ADAPTERS = {'iam_key': iam, 'role_trust': role, 'secret_policy': secret}


class Session:
    def client(self, name, **kwargs):
        return boto3.client(name, config=Config(connect_timeout=5, read_timeout=15, retries={'max_attempts': 2}), **kwargs)


def process(message, store, backend, config, sqs, queue_url, clock=time.time):
    assessment = store.get(message['assessment_id'])
    if not assessment or assessment.get('terminal') or int(assessment['evidence_version']) != int(message['expected_version']):
        return 'STALE'
    current = int(clock())
    if current >= assessment['verdict_deadline']:
        transition(store, assessment, timeout_result(assessment, 'VERDICT_DEADLINE_EXCEEDED'))
        return 'DEADLINE'
    if current < assessment['not_before']:
        sqs.send_message(QueueUrl=queue_url, MessageBody=json.dumps(message),
                         DelaySeconds=min(900, int(assessment['not_before'])-current))
        return 'EARLY_RESCHEDULED'
    backend.query_handles = dict(assessment.get('query_handles', {}))
    backend.query_namespace = assessment['record_id'] + '#' + str(assessment['analysis_attempts'])
    config = dict(config)
    snapshot = assessment.get('policy_snapshot')
    if snapshot is not None:
        config['trusted_principals'] = snapshot.get('trusted_principals', {})
    window, signals, reasons, scopes = ADAPTERS[assessment['policy_id']](assessment, backend, config)
    reasons += backend.errors
    if snapshot is None:
        reasons.append('DETECTION_POLICY_SNAPSHOT_UNAVAILABLE')
    if current < window['end'] + config.get('delivery_wait_seconds', 900):
        reasons.append('DELIVERY_DELAY')
    if config.get('regions') == []:
        reasons.append('NO_REGIONS_CONFIGURED')
    previous = assessment.get('result') or {}
    if previous.get('window') != window or previous.get('policy_digest') != assessment.get('policy_digest'):
        previous = None
    result = verdict(window, signals, reasons, assessment['phase'], previous,
                     policy_id=assessment['policy_id'], query_executed=True)
    result['policy_digest'] = assessment.get('policy_digest')
    result['policy_basis'] = 'DETECTION_TIME' if snapshot is not None else 'CURRENT_CONFIGURATION_LEGACY_FALLBACK'
    result['assessment_processed_at_epoch'] = current
    result['historical_query_error_codes'] = sorted(set(backend.errors))
    result['exposure_start_evidenced'] = bool(window.get('start_known'))
    result['query_scope'] = {'account': config['account_id'], 'regions': config['regions'],
                             'lookback_days': config['lookback_days']}
    attempts = int(assessment['analysis_attempts']) + 1
    retryable = any(
        any(code in reason for code in ('QUERY', 'DELAY', 'BUDGET', 'REGION'))
        for reason in reasons
    )

    # Research-only: one additional historical lookup after a first
    # closed-window UNKNOWN_START. This never manufactures a known start.
    # The existing attempt cap and verdict deadline still apply.
    onset_recheck = (
        config.get('research_unknown_start_recheck', False)
        and assessment['phase'] == 'INVESTIGATING_CLOSED_WINDOW'
        and not window.get('start_known', False)
        and attempts == 1
    )
    retryable = retryable or onset_recheck
    retry_at = None
    interval = 600
    if retryable and attempts < config.get('analysis_attempts', 3) and current + interval < assessment['verdict_deadline']:
        retry_at = current + interval
    transition(store, assessment, dict(result, result=result, analysis_attempts=attempts, query_handles=backend.query_handles), retry_at)
    return result['status']


def lambda_handler(event, context):
    config = json.loads(os.environ['EVIDENCE_CONFIG'])
    store = Store(boto3.client('dynamodb'), os.environ['FINDINGS_TABLE'])
    sqs = boto3.client('sqs')
    failed = []
    for record in event.get('Records', []):
        try:
            backend = Backends(Session(), config, remaining=lambda: context.get_remaining_time_in_millis()/1000)
            process(json.loads(record['body']), store, backend, config, sqs, os.environ['EVIDENCE_QUEUE_URL'])
        except Exception:
            logging.exception('Evidence processing failed; message %s will retry', record.get('messageId'))
            failed.append({'itemIdentifier': record['messageId']})
    return {'batchItemFailures': failed}
