"""Exposure is reconstructed only from recognized transitions, never scan time."""
from .model import timestamp
from cspm_common.baselines import valid, seconds
from cspm_common.state import digest


def history_complete(backend):
    return not any(str(e).split(':', 1)[0] in ('HISTORICAL_QUERY_TRUNCATED', 'PAGE_OR_TIME_BUDGET',
        'REGION_OR_QUERY_ERROR', 'ACCOUNT_SCOPE_MISMATCH', 'NO_REGIONS_CONFIGURED')
        for e in getattr(backend, 'errors', []))


def historical_baseline(assessment, lookback_days=7, events=None):
    if not isinstance((assessment.get('context') or {}).get('prior_safe_baseline'), dict):
        return None
    bound = base_window(assessment, lookback_days)
    observed = timestamp(assessment.get('context', {}).get('observed_at') or assessment['window_end'])
    baseline = valid(assessment, bound['start'], min(observed, bound['end']))
    if baseline and events:
        started, completed = seconds(baseline['observed_at']), seconds(baseline['read_completed_at'])
        # The read is not atomic across AWS APIs. Conservatively reject it if
        # any queried successful change could overlap its observation interval.
        if any(not e.get('errorCode') and timestamp(e['eventTime']) <= completed
               and timestamp(e['eventTime'])+1 > started for e in events):
            return None
    return baseline


def base_window(assessment, lookback_days=7):
    if assessment.get('original_window'):
        return dict(assessment['original_window'])
    end = timestamp(assessment['window_end'])
    floor = end - min(90, lookback_days) * 86400
    created = assessment.get('context', {}).get('created_at')
    if created:
        floor = max(floor, min(end, timestamp(created)))
    return {'start': floor, 'end': end, 'start_known': False,
            'start_basis': 'Bounded historical search; actual onset unknown',
            'end_basis': 'Verified/observed compliance upper bound' if assessment['phase'] in ('FINAL', 'INVESTIGATING_CLOSED_WINDOW') else 'Assessment cutoff; exposure still open'}


def replay_window(assessment, events, transition, initial=None, lookback_days=7, reconstruction_start=None, complete=True):
    window = base_window(assessment, lookback_days)
    if not complete:
        if not assessment.get('original_window'):
            window['onset_reasons'] = ['HISTORICAL_QUERY_INCOMPLETE']
        return window
    observed = timestamp(assessment.get('context', {}).get('observed_at') or assessment['window_end'])
    state, start = initial, None
    baseline = historical_baseline(assessment, lookback_days, events)
    floor = window['start'] if reconstruction_start is None else reconstruction_start
    if baseline:
        floor = max(floor, seconds(baseline['read_completed_at']))
        state = False
        window.update(onset_lower_bound=baseline['observed_at'], prior_safe_baseline_verified=True,
                      baseline_digest=baseline['baseline_digest'])
    safe_seen = baseline is not None or initial is False
    seen, last_when, states_at_time = set(), None, set()
    repair_id = assessment.get('remediation_request_id')
    for event in sorted(events, key=lambda e: (timestamp(e['eventTime']), e.get('eventID', ''))):
        when = timestamp(event['eventTime'])
        if when < floor or when > min(observed, window['end']) or event.get('errorCode'):
            continue
        if baseline and when <= seconds(baseline['read_completed_at']):
            continue  # Same-second events cannot establish ordering after the read.
        identity = event.get('eventID') or digest({k: v for k, v in event.items() if not k.startswith('_')})
        if identity in seen:
            continue
        seen.add(identity)
        # The verified repair closes this episode; it must not erase its onset.
        # Second-resolution eventTime cannot order it against observed_at.
        # Exclude only the exact acknowledged request, never arbitrary safe
        # events in that second (which may invalidate an earlier exposure).
        if repair_id and event.get('requestID') == repair_id:
            continue
        result = transition(event)
        if result == 'UNRELATED':
            continue
        if when != last_when:
            last_when, states_at_time = when, set()
        states_at_time.add(result)
        if len(states_at_time) > 1:
            window['onset_reasons'] = ['EVENT_ORDER_AMBIGUOUS']
            return dict(assessment['original_window']) if assessment.get('original_window') else window
        safe_seen = safe_seen or result is False
        if result is True and (state is False or event.get('_creates_resource')):
            start = when
        elif result is not True:
            start = None
        state = result
    if assessment.get('original_window'):
        return dict(assessment['original_window'])
    if state is True and start is not None:
        window.update(start=start, start_known=True, start_basis='Recognized logged transition from compliant/absent to violating')
    elif not safe_seen:
        window['onset_reasons'] = ['PRIOR_SAFE_BASELINE_MISSING']
    return window


def request(event):
    return event.get('requestParameters') or {}


def response(event):
    return event.get('responseElements') or {}


def items(value):
    if isinstance(value, dict):
        return value.get('items', [])
    return value if isinstance(value, list) else []
