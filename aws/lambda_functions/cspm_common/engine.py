"""Source-independent safety gates, preflight, mutation and verification."""
import fnmatch
import time
import logging
from datetime import datetime, timezone
from botocore.exceptions import ClientError, BotoCoreError
from .policy import ReviewRequired
from .state import digest, now, Busy


def security_state(value):
    """Canonical authorization facts; AWS transport metadata cannot authorize writes."""
    if isinstance(value, dict):
        return {k: security_state(v) for k, v in value.items() if k != 'ResponseMetadata'}
    if isinstance(value, (list, tuple)):
        return sorted((security_state(v) for v in value), key=digest)
    return value


def evidence_context(snapshot, observed_at=None, read_completed_at=None):
    """Retain only state needed for retrospective correlation; never raw secret data."""
    result = {'observed_at': observed_at or now()}
    if read_completed_at:
        result['read_completed_at'] = read_completed_at
    if (snapshot.get('key') or {}).get('CreateDate'):
        result['created_at'] = snapshot['key']['CreateDate'].isoformat()
    return result


def matches(value, patterns):
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


def gate(policy, target, snapshot, config):
    identity = snapshot.get('identity', target['arn'])
    if snapshot.get('service_owned') or matches(identity, config.get('never_touch', [])) or matches(target['arn'], config.get('never_touch', [])):
        return 'SKIPPED_EXCEPTION', 'Never-touch or service-owned resource; manual attention required'
    tags = {t['Key']: t['Value'] for t in snapshot.get('tags', [])}
    if matches(identity, config.get('exceptions', [])) or matches(target['arn'], config.get('exceptions', [])):
        return 'SKIPPED_EXCEPTION', 'Approved resource exception'
    if tags.get('AutoRemediate', '').lower() == 'false':
        return 'ESCALATED_FOR_REVIEW', 'Untrusted resource-tag exemption request; central approval required'
    if not matches(identity, config.get('protected_resources', [])) and not matches(target['arn'], config.get('protected_resources', [])):
        return 'SKIPPED_EXCEPTION', 'Outside explicitly configured protection scope'
    if snapshot.get('review'):
        return 'ESCALATED_FOR_REVIEW', snapshot['review']
    if snapshot.get('violation') is False:
        return None
    if policy == 'iam_key' and snapshot.get('used', {}).get('LastUsedDate') and config.get('used_key_policy', 'review') == 'review':
        return 'ESCALATED_FOR_REVIEW', 'Key has recorded usage; dependency review required'
    if policy == 'iam_key' and not snapshot.get('used', {}).get('LastUsedDate'):
        created = (snapshot.get('key') or {}).get('CreateDate')
        if (not isinstance(created, datetime) or created.tzinfo is None
                or created > datetime.now(timezone.utc)):
            return ('ESCALATED_FOR_REVIEW',
                    'Key creation timestamp missing, invalid, or in the future; manual review required')
    return None


class Engine:
    def __init__(self, adapter, store, config, sleep=time.sleep):
        self.adapter, self.store, self.config, self.sleep = adapter, store, config, sleep

    def remember_safe(self, target, snapshot, started, completed, source):
        if gate(self.adapter.policy, target, snapshot, self.config):
            return
        from .baselines import build
        baseline = build(self.adapter.policy, target, snapshot, digest(self.config), started,
                         completed, source, digest(security_state(snapshot)))
        if baseline:
            try:
                self.store.save_baseline(baseline)
            except (ClientError, BotoCoreError, Busy):
                logging.getLogger().warning('Safe baseline persistence failed; future onset may remain unknown')

    def run(self, target, source):
        identity = target['arn'].split('/access-key/')[0]
        # Target-level exclusions are knowable without AWS read permissions.
        exclusion = None
        if matches(identity, self.config.get('never_touch', [])) or matches(target['arn'], self.config.get('never_touch', [])):
            exclusion = 'Never-touch resource'
        elif matches(identity, self.config.get('exceptions', [])) or matches(target['arn'], self.config.get('exceptions', [])):
            exclusion = 'Approved resource exception'
        elif not any(matches(v, self.config.get('protected_resources', [])) for v in (identity, target['arn'])):
            exclusion = 'Outside explicitly configured protection scope'
        source = dict(source, policy_snapshot=self.config, policy_digest=digest(self.config))
        if exclusion:
            return self.store.observe(self.adapter.policy, target['arn'], dict(source, target=target), 'NOT_ASSESSED', exclusion,
                'SKIPPED_EXCEPTION')
        try:
            read_started = now()
            snapshot = self.adapter.read(target)
            read_completed = now()
        except (ClientError, BotoCoreError, ReviewRequired, ValueError, KeyError, TypeError) as exc:
            reason = exc.response['Error']['Code'] if isinstance(exc, ClientError) else type(exc).__name__
            return self.store.observe(self.adapter.policy, target['arn'], dict(source, target=target), 'UNKNOWN',
                                      'Safety conditions could not be established: ' + reason)
        if snapshot.get('posture') in ('UNKNOWN', 'NOT_ASSESSED'):
            return self.store.observe(self.adapter.policy, target['arn'], dict(source, target=target),
                snapshot['posture'], snapshot.get('review', 'Posture could not be established'), 'ESCALATED_FOR_REVIEW')
        if not snapshot['violation'] and any(t.get('Key') == 'AutoRemediate' and t.get('Value','').lower() == 'false' for t in snapshot.get('tags', [])):
            return self.store.observe(self.adapter.policy, target['arn'], dict(source, target=target),
                'UNKNOWN',
                'Untrusted resource-tag exemption request; central approval required', 'ESCALATED_FOR_REVIEW')
        context = evidence_context(snapshot, read_started, read_completed)
        if snapshot['violation']:
            prior = self.store.baseline(self.adapter.policy, target['arn'])
            if prior:
                context['prior_safe_baseline'] = prior
        else:
            self.remember_safe(target, snapshot, read_started, read_completed, source)
        claim = self.store.acquire(self.adapter.policy, target['arn'], dict(source, target=target,
            evidence_context=context, state_digest=digest(security_state(snapshot))), snapshot['violation'])
        if not claim:
            return {'action_taken': 'NO_MATERIAL_CHANGE' if snapshot['violation'] else 'ALREADY_COMPLIANT'}
        claim[1]['posture'] = 'VIOLATING' if snapshot['violation'] else 'COMPLIANT'
        if snapshot['violation']:
            claim[1]['evidence_context'] = context
        if not snapshot['violation']:
            return self.store.finish(claim, 'RESOLVED_EXTERNALLY', 'Compliant state observed; no repair credited',
                                     resolved=True, resolution='EXTERNAL')
        decision = gate(self.adapter.policy, target, snapshot, self.config)
        if decision:
            return self.store.finish(claim, *decision)
        # An interrupted mutation must never be blindly repeated after lease expiry.
        if claim[1].get('mutation_started'):
            return self.store.finish(claim, 'ESCALATED_FOR_REVIEW', 'Prior mutation interrupted; reconcile before another write')
        if claim[1].get('rejected_writes', 0) >= 3:
            return self.store.finish(claim, 'ESCALATED_FOR_REVIEW', 'Definitive write rejection retry limit reached; operator reconciliation required')
        writing = False
        try:
            from .research_hook import wait_before_revalidation
            wait_before_revalidation(self.store, self.adapter.policy, target, source)
            fresh_started = now()
            fresh = self.adapter.read(target)
            fresh_completed = now()
            if not fresh['violation']:
                self.remember_safe(target, fresh, fresh_started, fresh_completed, source)
                return self.store.finish(claim, 'RESOLVED_EXTERNALLY', 'Resolved before mutation', True, 'EXTERNAL')
            decision = gate(self.adapter.policy, target, fresh, self.config)
            if decision:
                return self.store.finish(claim, *decision)
            if digest(security_state(snapshot)) != digest(security_state(fresh)):
                return self.store.finish(claim, 'ESCALATED_FOR_REVIEW', 'State changed during preflight; no write performed')
            from .before_image import capture
            claim[1]['before_image'] = capture(self.adapter.policy, fresh)
            claim[1]['write_state'] = 'STARTED_UNCERTAIN'
            self.store.applying(claim, digest(security_state(fresh)))
            writing = True
            response = self.adapter.repair(target, fresh)
            writing = False
            receipt = {'request_id': response.get('ResponseMetadata', {}).get('RequestId', ''),
                       'precondition_hash': digest(security_state(fresh))}
            for attempt in range(3):
                after_started = now()
                after = self.adapter.read(target)
                after_completed = now()
                if not after['violation'] and self.adapter.verified(target, fresh, after):
                    self.remember_safe(target, after, after_started, after_completed, source)
                    receipt['postcondition_hash'] = digest(security_state(after))
                    claim[1]['write_state'] = 'VERIFIED'

                    return self.store.finish(claim, 'FIXED', 'System repair completed and postcondition verified',
                                             True, 'CSPM', receipt)
                if attempt < 2:
                    self.sleep(2 ** attempt)
            return self.store.finish(claim, 'FAILED', 'Write returned but postcondition remains unverified', receipt=receipt)
        except ReviewRequired as exc:
            if writing:
                claim[1]['mutation_started'] = False
                claim[1]['write_state'] = 'PRE_MUTATION_REVIEW'
            return self.store.finish(claim, 'ESCALATED_FOR_REVIEW', str(exc))
        except (ValueError, KeyError, TypeError) as exc:
            return self.store.finish(claim, 'ESCALATED_FOR_REVIEW', 'Cannot establish safety: ' + type(exc).__name__)
        except (ClientError, BotoCoreError) as exc:
            code = exc.response['Error']['Code'] if isinstance(exc, ClientError) else type(exc).__name__
            if writing and code in ('AccessDenied', 'AccessDeniedException', 'UnauthorizedOperation', 'ValidationException', 'InvalidParameterValue'):
                claim[1]['mutation_started'] = False
                claim[1]['write_state'] = 'DEFINITIVELY_REJECTED'
            elif not claim[1].get('mutation_started'):
                claim[1]['write_state'] = 'PRE_MUTATION_FAILED'
            if not claim[1].get('mutation_started'):
                count = int(claim[1].get('rejected_writes', 0)) + 1
                claim[1].update(rejected_writes=count, retry_eligible=count < 3,
                                retry_not_before=int(time.time()) + min(900, 60 * (2 ** (count-1))))
            return self.store.finish(claim, 'FAILED', 'Repair/verification failed: ' + code)
