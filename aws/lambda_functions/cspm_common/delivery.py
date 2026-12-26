"""Independent destination intents, committed with the result they describe."""
import time


def intents(record):
    result = []
    for kind in ('AUDIT', 'NOTIFICATION'):
        result.append({'record_id': f"OUTBOX#{record['event_id']}#{kind}",
            'schema_version': 2, 'delivery_kind': kind, 'pending_status': kind,
            'due_at': int(time.time()), 'attempts': 0, 'record': record,
            **({'episode_id': record['episode_id']} if record.get('episode_id') else {})})
    return result


def operations(store, record):
    return [store.put(job, 'attribute_not_exists(record_id)') for job in intents(record)]
