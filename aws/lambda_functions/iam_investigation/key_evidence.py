"""Exact access-key activity, with conservative MFA/key-state replay."""
from evidence_common.model import activity
from evidence_common.windows import replay_window, request, response, historical_baseline, history_complete

CHANGES = ['CreateUser', 'CreateAccessKey', 'UpdateAccessKey', 'DeleteAccessKey', 'EnableMFADevice', 'DeactivateMFADevice']


def investigate(assessment, backend, config):
    target = assessment['target']
    from evidence_common.windows import base_window
    bound = base_window(assessment, config['lookback_days'])
    history_start = bound['end'] - min(90, config['lookback_days']) * 86400
    changes = backend.history(CHANGES, history_start, bound['end'])
    state = {'active': None, 'devices': None}
    baseline = historical_baseline(assessment, config['lookback_days'], changes) if history_complete(backend) else None
    if baseline:
        facts = baseline['facts']
        state.update(active=facts['active'], devices=set(facts['mfa_devices']))
    def transition(event):
        p, r, name = request(event), response(event), event['eventName']
        key = r.get('accessKey') or {}
        user = p.get('userName') or key.get('userName') or (r.get('user') or {}).get('userName')
        if user != target.get('user'):
            return 'UNRELATED'
        if name == 'CreateUser':
            state.update(active=False, devices=set())
        elif name == 'CreateAccessKey' and key.get('accessKeyId') == target['id']:
            state['active'] = True
        elif name in ('UpdateAccessKey', 'DeleteAccessKey') and p.get('accessKeyId') == target['id']:
            status = p.get('status', p.get('Status'))
            state['active'] = False if name == 'DeleteAccessKey' else (status == 'Active' if status in ('Active', 'Inactive') else None)
        elif name == 'EnableMFADevice':
            if state['devices'] is not None:
                state['devices'].add(p.get('serialNumber'))
            else:
                return False  # At least one device now exists, but earlier inventory is unknown.
        elif name == 'DeactivateMFADevice':
            if state['devices'] is not None:
                state['devices'].discard(p.get('serialNumber'))
        else:
            return 'UNRELATED'
        if state['active'] is False or state['devices']:
            return False
        return True if state['active'] and state['devices'] == set() else None
    window = replay_window(assessment, changes, transition, lookback_days=config['lookback_days'],
                           reconstruction_start=history_start, complete=history_complete(backend))
    events = backend.history([target['id']], window['start'], window['end'], attribute='AccessKeyId')
    signals = [activity(e, 'ATTEMPT_ONLY' if e.get('errorCode') else 'SUCCESSFUL_USE',
                        'Specific long-term key; derived STS sessions and data events are outside this query.')
               for e in events if (e.get('userIdentity') or {}).get('accessKeyId') == target['id']]
    reasons = ['MFA_PRESTATE_UNKNOWN'] if not window['start_known'] and state['devices'] is None else []
    return window, signals, reasons, []
