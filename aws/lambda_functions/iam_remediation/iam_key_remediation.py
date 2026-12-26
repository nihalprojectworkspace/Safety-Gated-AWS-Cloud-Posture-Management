"""iam_key remediation: live reads, narrow repair and exact verification."""
import json
from cspm_common.adapter import BaseAdapter, pages, optional
from cspm_common.policy import ReviewRequired, document, many, restrict_policy

class Adapter(BaseAdapter):
    def inventory(self):
        for user in pages(self.c['iam'], 'list_users', 'Users'):
            for key in pages(self.c['iam'], 'list_access_keys', 'AccessKeyMetadata', UserName=user['UserName']):
                yield {'id': key['AccessKeyId'], 'user': user['UserName'], 'arn': user['Arn'] + '/access-key/' + key['AccessKeyId']}

    def read_state(self, t):
        iam = self.c['iam']
        user = iam.get_user(UserName=t['user'])['User']
        tags = list(pages(iam, 'list_user_tags', 'Tags', UserName=t['user']))
        keys = list(pages(iam, 'list_access_keys', 'AccessKeyMetadata', UserName=t['user']))
        key = next((k for k in keys if k['AccessKeyId'] == t['id']), None)
        mfa = list(pages(iam, 'list_mfa_devices', 'MFADevices', UserName=t['user']))
        used = iam.get_access_key_last_used(AccessKeyId=t['id']).get('AccessKeyLastUsed', {}) if key else {}
        return {'violation': bool(key and key['Status'] == 'Active' and not mfa), 'tags': tags,
                'identity': user['Arn'], 'key': key, 'mfa': mfa, 'used': used}

    def verified(self, t, before, after):
        return not after['violation'] and bool(after.get('key') and after['key']['Status'] == 'Inactive')

    def repair(self, t, snapshot):
        return self.c['iam'].update_access_key(UserName=t['user'], AccessKeyId=t['id'], Status='Inactive')

def lambda_handler(event, context):
    from cspm_common.runtime import lambda_handler as run
    return run(event, context)
