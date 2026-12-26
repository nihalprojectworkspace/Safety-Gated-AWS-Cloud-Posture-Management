"""secret_policy remediation: live reads, narrow repair and exact verification."""
import json
from cspm_common.adapter import BaseAdapter, pages, optional
from cspm_common.policy import ReviewRequired, document, many, restrict_policy, equivalent_policy

class Adapter(BaseAdapter):
    def inventory(self):
        for secret in pages(self.c['secretsmanager'], 'list_secrets', 'SecretList'):
            yield {'id': secret['ARN'], 'arn': secret['ARN']}

    def read_state(self, t):
        sm = self.c['secretsmanager']
        secret = sm.describe_secret(SecretId=t['id'])
        raw = sm.get_resource_policy(SecretId=t['id']).get('ResourcePolicy')
        result = {'tags': secret.get('Tags', []), 'identity': secret['ARN'],
                  'service_owned': bool(secret.get('OwningService')), 'policy': document(raw) if raw else None}
        if not raw:
            return dict(result, violation=False)
        try:
            corrected, changed = restrict_policy(raw, ['secretsmanager:GetSecretValue',
                'secretsmanager:BatchGetSecretValue'], self.config.get('trusted_principals', {}), secret['ARN'])
            result.update(violation=changed, corrected=corrected)
            if changed and not corrected['Statement'] and secret['ARN'] not in self.config.get('approved_secret_policy_deletions', []):
                result['review'] = 'Empty replacement policy requires explicit manual deletion approval'
        except ReviewRequired as exc:
            result.update(violation=True, posture='UNKNOWN', review=str(exc))
        return result

    def verified(self, t, before, after):
        if after['violation']:
            return False
        if not before['corrected']['Statement']:
            return after.get('policy') is None and not after.get('absent')
        return equivalent_policy(after.get('policy'), before['corrected'])

    def repair(self, t, snapshot):
        if not snapshot['corrected']['Statement']:
            if t['arn'] not in self.config.get('approved_secret_policy_deletions', []):
                raise ReviewRequired('Secret policy deletion is not explicitly approved')
            return self.c['secretsmanager'].delete_resource_policy(SecretId=t['id'])
        policy = json.dumps(snapshot['corrected'])
        check = self.c['secretsmanager'].validate_resource_policy(SecretId=t['id'], ResourcePolicy=policy)
        if not check.get('PolicyValidationPassed'):
            raise ReviewRequired('Secrets Manager policy validation rejected replacement')
        return self.c['secretsmanager'].put_resource_policy(SecretId=t['id'], ResourcePolicy=policy, BlockPublicPolicy=True)

def lambda_handler(event, context):
    from cspm_common.runtime import lambda_handler as run
    return run(event, context)
