"""Opt-in, fixture-scoped DynamoDB barrier for controlled TOCTOU tests.

Disabled by default. No production execution waits unless Terraform enables the
hook AND the caller provides a valid token AND the target is in the exact allowlist.
A timeout escalates to review without mutating the target.
"""
import json
import os
import re
import time
from .policy import ReviewRequired


def wait_before_revalidation(store, policy, target, source):
    if os.environ.get('CSPM_RESEARCH_HOOK_ENABLED', '').lower() != 'true':
        return
    if source.get('source') != 'RESEARCH_E2_DIRECT':
        return
    token = source.get('research_barrier_token', '')
    if not isinstance(token, str) or not re.fullmatch(r'[0-9a-f]{32}', token):
        return
    allowed = json.loads(os.environ.get('CSPM_RESEARCH_HOOK_ALLOWED_RESOURCES', '[]'))
    arn = target.get('arn', '')
    identity = arn.split('/access-key/', 1)[0]
    if arn not in allowed and identity not in allowed:
        raise ReviewRequired('Research barrier target not in explicit fixture allowlist')
    key = 'RESEARCH_HOOK#' + token
    try:
        store.client.put_item(TableName=store.table,
            Item=store.encode({'record_id': key, 'policy_id': policy,
                'resource_arn': arn, 'state': 'WAITING',
                'expires_at': int(time.time()) + 3600}),
            ConditionExpression='attribute_not_exists(record_id)')
        stop = time.monotonic() + 45
        while time.monotonic() < stop:
            row = store.get(key)
            if row and row.get('state') == 'RELEASED':
                return
            time.sleep(0.25)
    except ReviewRequired:
        raise
    except Exception as exc:
        raise ReviewRequired('Research barrier unavailable: ' + type(exc).__name__) from exc
    raise ReviewRequired('Research barrier expired without release; no mutation performed')
