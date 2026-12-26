from botocore.exceptions import ClientError

def pages(client, operation, key, **kwargs):
    for page in client.get_paginator(operation).paginate(**kwargs):
        yield from page.get(key, [])

def optional(call, absent, **kwargs):
    try:
        return call(**kwargs)
    except ClientError as exc:
        if exc.response['Error']['Code'] in absent:
            return {}
        raise

class BaseAdapter:
    def __init__(self, policy, clients, config, account, region):
            self.policy, self.c, self.config = policy, clients, config
            self.account, self.region = account, region

    def read(self, target):
            try:
                return self.read_state(target)
            except ClientError as exc:
                if exc.response['Error']['Code'] in ('NoSuchEntity', 'NoSuchEntityException', 'NoSuchBucket', 'ResourceNotFoundException', 'InvalidGroup.NotFound'):
                    return {'violation': False, 'tags': [], 'absent': True}
                raise
