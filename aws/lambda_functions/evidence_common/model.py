import datetime as dt


def timestamp(value):
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, dt.datetime):
        return int(value.timestamp())
    return int(dt.datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp())


def iso(value):
    return dt.datetime.fromtimestamp(value, dt.timezone.utc).isoformat()


def principal(event):
    identity = event.get('userIdentity') or {}
    return identity.get('arn') or identity.get('principalId') or identity.get('invokedBy') or 'UNKNOWN'


def approved(event, allowlist):
    identity = event.get('userIdentity') or {}
    issuer = identity.get('sessionContext', {}).get('sessionIssuer', {}).get('arn')
    # Exact role issuer is useful for sessions; retain the actual caller in evidence.
    caller = principal(event)
    account = identity.get('accountId') or (caller.split(':')[4] if caller.startswith('arn:') and len(caller.split(':')) > 4 else '')
    account_trust = account and (account in allowlist or f'arn:aws:iam::{account}:root' in allowlist)
    return bool(caller in allowlist or (issuer is not None and issuer in allowlist) or account_trust)


def activity(event, signal, note=''):
    """Persist only a bounded whitelist; never response bodies or secret values."""
    return {'event_id': str(event.get('eventID', ''))[:128], 'time': event.get('eventTime', ''),
            'action': event.get('eventName', ''), 'principal': principal(event)[:512],
            'region': event.get('awsRegion', ''), 'source_ip': str(event.get('sourceIPAddress', ''))[:128],
            'signal': signal, 'note': note, 'success': not bool(event.get('errorCode'))}


def dimensions(window, reasons, status, policy_id=None, query_executed=False):
    codes = {r.split(':', 1)[0] for r in reasons}
    query_codes = sorted(c for c in codes if any(v in c for v in ('QUERY', 'BUDGET', 'SAMPLE_LIMIT', 'RESULT_LIMIT', 'REGION', 'TRUNCATED'))
                         or c == 'ACCOUNT_SCOPE_MISMATCH')
    errors = any('ERROR' in c or c in ('NO_REGIONS_CONFIGURED', 'ACCOUNT_SCOPE_MISMATCH') for c in query_codes)
    limited = any(any(v in c for v in ('BUDGET', 'LIMIT', 'TRUNCATED')) for c in query_codes)
    query_status = ('ERROR' if errors else 'RUNNING' if 'QUERY_RUNNING' in codes else
                    'LIMITED' if limited else 'COMPLETED_WITHIN_SCOPE' if query_executed else 'UNKNOWN')
    telemetry = sorted(c for c in codes if any(v in c for v in ('TELEMETRY', 'HEARTBEAT', 'LOGGING')))
    coverage = ('NOT_CONFIGURED' if any('NOT_CONFIGURED' in c for c in telemetry) else
                'PARTIAL' if telemetry or errors or limited or 'QUERY_RUNNING' in codes else
                'SCOPE_QUALIFIED' if query_executed else 'UNKNOWN')
    onset = ('KNOWN_TRANSITION' if window.get('start_known') is True else
             'BOUNDED_UNKNOWN' if window.get('prior_safe_baseline_verified') is True and window.get('onset_lower_bound') is not None else 'UNKNOWN')
    result = {'onset_status': onset, 'onset_basis': window.get('start_basis'),
              'activity_telemetry_coverage': coverage,
              'query_health': {'status': query_status, 'reason_codes': query_codes},
              'delivery_assurance': 'BEST_EFFORT_NOT_ATTESTED', 'activity_status': status,
              'authorization_attribution': 'NOT_ASSESSED'}
    if onset == 'BOUNDED_UNKNOWN' or window.get('prior_safe_baseline_verified') is True:
        result['onset_lower_bound'] = window.get('onset_lower_bound')
    return result


def verdict(window, signals, reasons, phase, previous=None, policy_id=None, query_executed=False):
    reasons = sorted(set(reasons + window.get('onset_reasons', []) + ([] if window['start_known'] else ['UNKNOWN_START'])))
    if phase == 'INTERIM':
        reasons = sorted(set(reasons + ['OPEN_EXPOSURE_WINDOW']))
    old_signals = (previous or {}).get('signals', [])
    unique = {}
    for signal in old_signals + signals:
        key = (signal.get('event_id'), signal.get('time'), signal.get('signal'), signal.get('principal'))
        unique[key] = signal
    values = list(unique.values())
    if len(values) > 50:
        reasons = sorted(set(reasons + ['SIGNAL_SAMPLE_LIMIT']))
    # Preserve valid positive observations even when attempts fill the sample cap.
    positive_types = ('SUCCESSFUL_USE', 'CONTENT_READ', 'CONTENT_WRITE', 'METADATA_ACCESS', 'ATTEMPT_ONLY')
    def is_positive(signal):
        if signal.get('signal') not in positive_types:
            return False
        return True

    values.sort(key=lambda signal: not is_positive(signal))
    signals = values[:50]
    positive = any(is_positive(s) for s in signals)

    if positive:
        status = 'ACTIVITY_OBSERVED'
    elif not reasons:
        status = 'NO_ACTIVITY_OBSERVED'
    else:
        status = 'INCONCLUSIVE'
    coverage = ('NOT_CONFIGURED' if any('NOT_CONFIGURED' in r for r in reasons) else
                'UNKNOWN_START' if 'UNKNOWN_START' in reasons else
                'DELAYED' if reasons and all(r in ('DELIVERY_DELAY', 'QUERY_RUNNING') for r in reasons) else
                'PARTIAL' if reasons else 'COMPLETE_WITHIN_SCOPE')
    if status == 'NO_ACTIVITY_OBSERVED':
        interpretation = (
            'No matching activity was found in the recorded query scope. '
            'AWS telemetry delivery is best effort; this does not prove no activity occurred.'
        )
    elif status == 'ACTIVITY_OBSERVED':
        interpretation = (
            'Matching activity was recorded within the evidence classification used for this '
            'assessment. Activity does not prove exploitation or authorization through the '
            'misconfiguration; inspect signal attribution and coverage.'
        )
    else:
        interpretation = (
            'The available telemetry does not support a definitive activity conclusion. '
            'Inspect coverage reasons, missing baselines, and source-specific scope.'
        )

    return {
        'status': status, 'phase': phase, 'coverage': coverage,
        'coverage_reasons': reasons, 'window': window, 'signals': signals,
        **dimensions(window, reasons, status, policy_id, query_executed),
        'negative_evidence_scope': 'RECORDED_QUERIES_ONLY',
        'interpretation': interpretation,
    }
