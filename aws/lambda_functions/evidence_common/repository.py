"""CAS assessment revisions and atomic scheduling. Never update remediation outcomes."""
import time
from botocore.exceptions import ClientError
from cspm_common.state import now

DELAYS = {
    'iam_key': 600,        # 10 minutes
    'role_trust': 600,     # 10 minutes
    'secret_policy': 600,  # 10 minutes
}


def assessment_items(store, episode, excluded=False, deadline_seconds=7200):
    current = int(time.time())
    pointer_key = 'ASSESSMENT_HEAD#' + episode['episode_id']
    pointer = store.get(pointer_key)
    previous_revision = int(pointer['assessment_revision']) if pointer else int(episode['revision'])-1
    revision = previous_revision + 1
    key = f"ASSESSMENT#{episode['episode_id']}#{revision}"
    assessment = {'record_id': key, 'episode_id': episode['episode_id'], 'assessment_revision': revision,
        'policy_snapshot': episode.get('policy_snapshot'), 'policy_digest': episode.get('policy_digest'),
        'posture': episode.get('posture'), 'finding_id': episode.get('finding_id'),
        'remediation_status': episode.get('action_taken') if episode.get('action_taken') in
            ('FIXED', 'FAILED', 'SKIPPED_EXCEPTION', 'ESCALATED_FOR_REVIEW') else None,
        'policy_id': episode['policy_id'], 'resource_arn': episode['resource_arn'],
        'evidence_version': 0, 'analysis_attempts': 0, 'created_at': now(),
        'status': 'NOT_APPLICABLE' if excluded else 'PENDING', 'terminal': excluded,
        'phase': 'FINAL' if excluded else 'INVESTIGATING_CLOSED_WINDOW' if episode['state'] == 'CLOSED' else 'INTERIM',
        'target': episode['candidate'].get('target', {}), 'context': episode.get('evidence_context', {}),
        'window_end': episode.get('window_end') or now(),
        'not_before': current + DELAYS[episode['policy_id']], 'verdict_deadline': current + deadline_seconds,
        'supersedes': f"ASSESSMENT#{episode['episode_id']}#{revision-1}" if revision > 1 else '',
        'remediation_revision': episode['revision'], 'schema_version': 2}
    # CloudTrail timestamps can place our repair in the same second as the
    # last violating observation. Preserve its exact identity for onset replay.
    repair_id = (episode.get('receipt') or {}).get('request_id')
    if (episode.get('action_taken') == 'FIXED' and episode.get('write_state') == 'VERIFIED'
            and episode.get('resolution') == 'CSPM' and repair_id):
        assessment['remediation_request_id'] = repair_id
    assessment['initial_eligible_at'] = assessment['not_before']
    episode['latest_assessment_id'] = key
    if not excluded:
        assessment['pending_status'] = 'EVIDENCE_PENDING'
        assessment['due_at'] = assessment['verdict_deadline']
    else:
        assessment.update(coverage_reasons=['POSTURE_NOT_ESTABLISHED' if episode.get('posture') == 'UNKNOWN' else 'APPROVED_EXCEPTION_OR_OUTSIDE_SCOPE'])
    operations = [store.put(assessment, 'attribute_not_exists(record_id)'),
        store.put({'record_id': pointer_key, 'assessment_revision': revision, 'assessment_id': key},
            'assessment_revision = :r' if pointer else 'attribute_not_exists(record_id)',
            {':r': previous_revision} if pointer else None)]
    if not excluded:
        operations.append(store.put(job_item(assessment, current), 'attribute_not_exists(record_id)'))
    return operations


def job_item(assessment, current=None):
    version = int(assessment['evidence_version'])
    return {'record_id': f"EVIDENCE_JOB#{assessment['record_id']}#{version}",
            'pending_status': 'EVIDENCE_DISPATCH', 'due_at': current or int(time.time()),
            'assessment_id': assessment['record_id'], 'expected_version': version,
            'not_before': assessment['not_before'], 'attempts': 0}


def transition(store, assessment, result, retry_at=None):
    """Stale worker/DLQ/watchdog results lose without modifying a newer revision."""
    updated = dict(assessment)
    version = int(assessment['evidence_version'])
    updated.update(result, evidence_version=version+1, updated_at=now(), terminal=retry_at is None)
    if 'result' not in result:
        updated['result'] = dict(result)
    if retry_at is None and assessment.get('phase') == 'INVESTIGATING_CLOSED_WINDOW':
        result = dict(result, phase='FINAL')
        updated['phase'] = 'FINAL'
        if 'result' in updated:
            updated['result'] = dict(updated['result'], phase='FINAL')
    operations = []
    if retry_at is not None:
        updated['not_before'] = retry_at
        operations.append(store.put(job_item(updated), 'attribute_not_exists(record_id)'))
    else:
        updated.pop('pending_status', None)
        updated.pop('due_at', None)
        event_id = f"evidence#{assessment['episode_id']}#{assessment['assessment_revision']}"
        record = {'event_id': event_id, 'episode_id': assessment['episode_id'],
            'policy_digest': assessment.get('policy_digest'), 'finding_id': assessment.get('finding_id'), 'assessment_id': assessment['record_id'],
            'evidence_version': version+1, 'remediation_status': assessment.get('remediation_status'),
            'episode_record_id': 'EPISODE#'+assessment['episode_id'],
            'revision': assessment['assessment_revision'], 'record_kind': 'EVIDENCE',
            'timestamp': now(), 'misconfiguredService': assessment['policy_id'],
            'resource_id': assessment['resource_arn'], 'action_taken': result['status'],
            'trigger_event_name': 'HISTORICAL_INVESTIGATION', 'actor_arn': 'evidence-worker',
            'detail': result.get('interpretation', 'Historical assessment'), 'evidence': result}
        record.update(schema_version=2, remediation_revision=assessment.get('remediation_revision'))
        from cspm_common.delivery import operations as deliveries
        operations.extend(deliveries(store, record))
    if result.get('status') == 'ACTIVITY_OBSERVED':
        # Monotonic episode indicator; no merging of incompatible evidence windows.
        operations.append(store.put({'record_id':'ACTIVITY#'+assessment['episode_id'],
            'episode_id':assessment['episode_id'], 'observed':True,
            'assessment_id':assessment['record_id'], 'assessment_revision':assessment['assessment_revision'],
            'policy_digest':assessment.get('policy_digest'), 'window':result.get('window', {})},
            'attribute_not_exists(record_id) OR attribute_exists(record_id)'))
    operations.insert(0, store.put(updated, 'evidence_version = :v AND terminal = :f', {':v': version, ':f': False}))
    try:
        store.transact(operations)
        return True
    except ClientError as exc:
        if exc.response['Error']['Code'] == 'TransactionCanceledException':
            return False
        raise


def reassess(store, episode_id, request_id, reason, requester, apply=False):
    """Allocate a correction without touching HEAD, EPISODE or the old assessment."""
    from cspm_common.state import digest
    if not request_id or not reason or not requester:
        raise ValueError('Request ID, correction reason and requester are required')
    request_key = 'CORRECTION#' + digest([episode_id, request_id])
    previous_request = store.get(request_key)
    if previous_request:
        if previous_request['reason'] != reason or previous_request['requester'] != requester:
            raise ValueError('Request ID already used with different parameters')
        return previous_request
    episode = store.get('EPISODE#' + episode_id)
    if not episode:
        raise ValueError('Episode not found')
    pointer_key = 'ASSESSMENT_HEAD#' + episode_id
    pointer = store.get(pointer_key)
    revision = int(pointer['assessment_revision']) if pointer else int(episode['revision'])
    original = store.get(pointer['assessment_id'] if pointer else f'ASSESSMENT#{episode_id}#{revision}')
    if not original or not original.get('terminal'):
        raise ValueError('Latest assessment must be terminal before correction')
    if not original.get('policy_snapshot') or not original.get('policy_digest'):
        raise ValueError('Original policy snapshot required; cannot silently use current policy')
    current = int(time.time())
    corrected = {k: original[k] for k in ('episode_id', 'policy_id', 'resource_arn', 'finding_id',
        'policy_snapshot', 'policy_digest', 'posture', 'remediation_status', 'remediation_revision',
        'target', 'context', 'window_end', 'remediation_request_id') if k in original}
    corrected.update(record_id=f'ASSESSMENT#{episode_id}#{revision+1}', schema_version=2,
        assessment_revision=revision+1, evidence_version=0, analysis_attempts=0, status='PENDING',
        terminal=False, phase='INVESTIGATING_CLOSED_WINDOW' if original['phase']=='FINAL' else 'INTERIM',
        supersedes=original['record_id'], correction_reason=reason, requester=requester,
        original_window=original.get('window', {}), created_at=now(), not_before=current,
        verdict_deadline=current+7200, pending_status='EVIDENCE_PENDING', due_at=current+7200)
    corrected['initial_eligible_at'] = current
    request = {'record_id': request_key, 'assessment_id': corrected['record_id'],
               'reason': reason, 'requester': requester, 'created_at': now()}
    if apply:
        store.transact([store.put(request, 'attribute_not_exists(record_id)'),
            store.put(corrected, 'attribute_not_exists(record_id)'),
            store.put(job_item(corrected), 'attribute_not_exists(record_id)'),
            store.put({'record_id': pointer_key, 'assessment_id': corrected['record_id'], 'assessment_revision': revision+1},
                'assessment_revision = :r' if pointer else 'attribute_not_exists(record_id)', {':r': revision} if pointer else None)])
    return dict(request, applied=apply)


def timeout_result(assessment, reason):
    from .model import dimensions, verdict
    previous = assessment.get('result', {})
    # A recovery timeout cannot downgrade already observed positive activity.
    status = 'ACTIVITY_OBSERVED' if previous.get('status') == 'ACTIVITY_OBSERVED' else 'INCONCLUSIVE'
    reasons = sorted(set(previous.get('coverage_reasons', []) + [reason]))
    fields = dimensions(previous.get('window', {}), reasons, status, assessment.get('policy_id'))
    fields['query_health'] = {'status': 'TIMED_OUT', 'reason_codes': sorted(set(fields['query_health']['reason_codes'] + [reason]))}
    fields['activity_telemetry_coverage'] = 'NOT_CONFIGURED' if previous.get('activity_telemetry_coverage') == 'NOT_CONFIGURED' else 'PARTIAL'
    return {'status': status, 'phase': assessment['phase'], 'coverage': 'PARTIAL', **fields,
            'coverage_reasons': reasons,
            'signals': previous.get('signals', []), 'window': previous.get('window', {}),
            'interpretation': 'Recovery ended this assessment; telemetry is incomplete.'}
