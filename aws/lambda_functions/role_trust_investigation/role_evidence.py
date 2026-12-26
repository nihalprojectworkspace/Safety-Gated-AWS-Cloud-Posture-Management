"""Role trust changes and successful versus denied role assumptions."""
from cspm_common.policy import restrict_policy, ReviewRequired
from evidence_common.model import activity, approved, principal
from evidence_common.windows import base_window, replay_window, request, history_complete

CHANGES = ['CreateRole', 'UpdateAssumeRolePolicy', 'DeleteRole']
ACTIONS = ['AssumeRole', 'AssumeRoleWithSAML', 'AssumeRoleWithWebIdentity']


def investigate(assessment, backend, config):
    target = assessment['target']; bound = base_window(assessment, config['lookback_days'])
    changes = backend.history(CHANGES, bound['start'], bound['end'])
    def transition(event):
        p = request(event)
        if p.get('roleName') != target['id']:
            return 'UNRELATED'
        if event['eventName'] == 'DeleteRole':
            return False
        raw = p.get('assumeRolePolicyDocument') or p.get('policyDocument')
        if not raw:
            return None
        try:
            _, changed = restrict_policy(raw, ['sts:'+a for a in ACTIONS], config['trusted_principals'])
            if event['eventName'] == 'CreateRole':
                event['_creates_resource'] = True
            return changed
        except (ReviewRequired, ValueError, TypeError):
            return None
    window = replay_window(assessment, changes, transition, lookback_days=config['lookback_days'], complete=history_complete(backend))
    events = backend.history(ACTIONS, window['start'], window['end'])
    allow = sum(config['trusted_principals'].values(), [])
    matching = [e for e in events if request(e).get('roleArn') == target['arn'] and not approved(e, allow)]
    signals = [activity(e, 'NEEDS_REVIEW' if principal(e) == 'UNKNOWN' else 'ATTEMPT_ONLY' if e.get('errorCode') else 'SUCCESSFUL_USE',
                        'Role assumption recorded; trust repair does not revoke issued sessions.')
               for e in matching]
    return window, signals, ['PRINCIPAL_UNKNOWN'] if any(principal(e) == 'UNKNOWN' for e in matching) else [], []
