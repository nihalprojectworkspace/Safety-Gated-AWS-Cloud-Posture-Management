"""Bounded safe-read facts. A baseline is a lower bound, never an onset."""
from datetime import datetime
import json
from .state import digest


def seconds(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('Observation timestamp must have a timezone')
    return parsed.timestamp()


def build(policy, target, snapshot, policy_digest, started, completed, source, state_hash):
    if snapshot.get('violation') is not False or snapshot.get('absent') or snapshot.get('review'):
        return None
    if snapshot.get('posture') in ('UNKNOWN', 'NOT_ASSESSED'):
        return None
    facts = {}
    if policy == 'iam_key':
        key, devices = snapshot.get('key'), snapshot.get('mfa')
        if (not key or key.get('AccessKeyId') != target.get('id') or
                key.get('Status') not in ('Active', 'Inactive') or not isinstance(devices, list)
                or any(not d.get('SerialNumber') for d in devices)):
            return None
        facts = {'active': key['Status'] == 'Active',
                 'mfa_devices': sorted(d['SerialNumber'] for d in devices)}
    baseline = {'schema_version': 1, 'policy_id': policy, 'resource_arn': target['arn'],
                'policy_digest': policy_digest, 'posture': 'COMPLIANT', 'verified_read': True,
                'observed_at': started, 'read_completed_at': completed,
                'state_hash': state_hash, 'facts': facts,
                'provenance': {'source': source.get('source', 'SCAN'),
                               'event_id': source.get('event_id'), 'observer': 'REMEDIATION_ENGINE'}}
    baseline['baseline_digest'] = digest(baseline)
    return baseline if len(json.dumps(baseline).encode('utf-8')) <= 8192 else None


def valid(assessment, floor, observed):
    """Validate the exact copied baseline; never fetch today's state during replay."""
    b = (assessment.get('context') or {}).get('prior_safe_baseline')
    if not isinstance(b, dict):
        return None
    try:
        started, completed = seconds(b['observed_at']), seconds(b['read_completed_at'])
        payload = {k: v for k, v in b.items() if k != 'baseline_digest'}
        if payload.get('schema_version') != 1:
            return None
        payload['schema_version'] = 1  # DynamoDB returns numbers as Decimal.
        if not floor <= started <= completed <= observed:
            return None
        if (b.get('verified_read') is not True or b.get('posture') != 'COMPLIANT'
                or b.get('policy_id') != assessment.get('policy_id')
                or b.get('resource_arn') != assessment.get('target', {}).get('arn')
                or not assessment.get('policy_digest') or b.get('policy_digest') != assessment['policy_digest']
                or not b.get('state_hash') or (b.get('provenance') or {}).get('observer') != 'REMEDIATION_ENGINE'
                or b.get('baseline_digest') != digest(payload)):
            return None
        facts = b.get('facts') or {}
        if b['policy_id'] == 'iam_key':
            if (type(facts.get('active')) is not bool or not isinstance(facts.get('mfa_devices'), list)
                    or any(not isinstance(d, str) or not d for d in facts['mfa_devices'])
                    or (facts['active'] and not facts['mfa_devices'])):
                return None
        return b
    except (ValueError, TypeError, KeyError, OverflowError):
        return None
