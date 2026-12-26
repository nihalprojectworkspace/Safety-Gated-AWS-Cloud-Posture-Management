"""Resource-policy history and value retrieval metadata; never secret contents."""
from cspm_common.policy import restrict_policy, ReviewRequired
from evidence_common.model import activity, approved, principal
from evidence_common.windows import base_window, replay_window, request, response, history_complete

CHANGES = ['CreateSecret', 'PutResourcePolicy', 'DeleteResourcePolicy', 'DeleteSecret']


def matches(value, target):
    return value in (target['arn'], target['arn'].split(':secret:', 1)[-1].rsplit('-', 1)[0])


def investigate(assessment, backend, config):
    target = assessment['target']; bound = base_window(assessment, config['lookback_days'])
    changes = backend.history(CHANGES, bound['start'], bound['end'])
    def transition(event):
        p, r = request(event), response(event)
        if event.get('awsRegion') != target['arn'].split(':')[3]:
            return 'UNRELATED'
        if not matches(p.get('secretId') or r.get('arn') or r.get('aRN') or p.get('name'), target):
            return 'UNRELATED'
        if event['eventName'] == 'CreateSecret':
            return False
        # Removing a Deny can change effective permissions: do not assume safe.
        if event['eventName'] in ('DeleteResourcePolicy', 'DeleteSecret'):
            return None
        try:
            return restrict_policy(p.get('resourcePolicy'), ['secretsmanager:GetSecretValue',
                'secretsmanager:BatchGetSecretValue'], config['trusted_principals'], target['arn'])[1]
        except (ReviewRequired, TypeError, ValueError):
            return None
    window = replay_window(assessment, changes, transition, lookback_days=config['lookback_days'], complete=history_complete(backend))
    events = backend.history(['GetSecretValue', 'BatchGetSecretValue'], window['start'], window['end'])
    allow = sum(config['trusted_principals'].values(), [])
    signals, reasons = [], []
    for event in events:
        if event.get('awsRegion') != target['arn'].split(':')[3]:
            continue
        p = request(event)
        if event['eventName'] == 'BatchGetSecretValue':
            if any(matches(value, target) for value in p.get('secretIdList', [])):
                # Top-level batch success does not establish each secret's success.
                signals.append(activity(event, 'NEEDS_REVIEW', 'Batch request included target; use per-secret derived events to establish retrieval.'))
                reasons.append('BATCH_RESULT_AMBIGUITY')
        elif matches(p.get('secretId'), target) and not approved(event, allow):
            if principal(event) == 'UNKNOWN':
                reasons.append('PRINCIPAL_UNKNOWN')
                signals.append(activity(event, 'NEEDS_REVIEW', 'Target request recorded, but caller attribution is missing.'))
                continue
            signals.append(activity(event, 'ATTEMPT_ONLY' if event.get('errorCode') else 'SUCCESSFUL_USE',
                                    'Retrieval recorded; identity/KMS authorization and later use are not inferred.'))
    return window, signals, reasons, []
