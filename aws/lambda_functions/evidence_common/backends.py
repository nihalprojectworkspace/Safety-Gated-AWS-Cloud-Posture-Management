"""Bounded, paginated, read-only AWS queries. Coverage errors travel with results."""
import json
import time
from .model import timestamp
from datetime import datetime, timezone
from botocore.exceptions import ClientError


class Backends:
    def __init__(self, session, config, remaining=lambda: 240, sleep=time.sleep):
        self.session, self.config, self.remaining, self.sleep = session, config, remaining, sleep
        self.pages_left = int(config.get('page_budget', 60))
        self.last_lookup = {}
        self.errors = []
        self.query_namespace = ''
        self.query_handles = {}

    def history(self, names, start, end, attribute='EventName'):
        events = {}
        for region in self.config['regions']:
            client = self.session.client('cloudtrail', region_name=region)
            for name in names:
                args = {'LookupAttributes': [{'AttributeKey': attribute, 'AttributeValue': name}],
                        'StartTime': datetime.fromtimestamp(start, timezone.utc),
                        'EndTime': datetime.fromtimestamp(end, timezone.utc), 'MaxResults': 50}
                while True:
                    if self.pages_left <= 0 or self.remaining() < 30:
                        self.errors.append('PAGE_OR_TIME_BUDGET')
                        self.errors.append('HISTORICAL_QUERY_TRUNCATED')
                        return list(events.values())
                    self.pages_left -= 1
                    delay = .55 - (time.monotonic() - self.last_lookup.get(region, 0))
                    if delay > 0:
                        self.sleep(delay)
                    self.last_lookup[region] = time.monotonic()
                    try:
                        response = client.lookup_events(**args)
                        for record in response.get('Events', []):
                            event = json.loads(record['CloudTrailEvent'])
                            if not start <= timestamp(event['eventTime']) <= end:
                                continue
                            if event.get('recipientAccountId', self.config['account_id']) != self.config['account_id']:
                                self.errors.append('ACCOUNT_SCOPE_MISMATCH')
                                continue
                            events[event.get('eventID', record.get('EventId', str(len(events))))] = event
                    except (ClientError, ValueError, KeyError, TypeError):
                        self.errors.append('REGION_OR_QUERY_ERROR:' + region)
                        break
                    if not response.get('NextToken'):
                        break
                    args['NextToken'] = response['NextToken']
        return list(events.values())

