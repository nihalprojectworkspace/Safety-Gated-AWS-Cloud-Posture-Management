"""role_trust remediation: live reads, narrow repair and exact verification."""
import json
from cspm_common.adapter import BaseAdapter, pages, optional
from cspm_common.policy import ReviewRequired, document, many, restrict_policy, equivalent_policy

class Adapter(BaseAdapter):
    def inventory(self):
        for role in pages(self.c['iam'], 'list_roles', 'Roles'):
            yield {'id': role['RoleName'], 'arn': role['Arn']}

    def read_state(self, t):
        iam = self.c['iam']
        role = iam.get_role(RoleName=t['id'])['Role']
        tags = list(pages(iam, 'list_role_tags', 'Tags', RoleName=t['id']))
        raw = document(role['AssumeRolePolicyDocument'])
        result = {'tags': tags, 'identity': role['Arn'], 'policy': raw,
                  'service_owned': role.get('Path', '').startswith('/aws-service-role/')}
        try:
            corrected, changed = restrict_policy(raw, ['sts:AssumeRole', 'sts:AssumeRoleWithSAML',
                'sts:AssumeRoleWithWebIdentity'], self.config.get('trusted_principals', {}))
            result.update(violation=changed, corrected=corrected)
            if changed and not any(s['Effect'] == 'Allow' for s in corrected['Statement']):
                result['review'] = 'Repair would leave role without an Allow statement'
        except ReviewRequired as exc:
            result.update(violation=True, posture='UNKNOWN', review=str(exc))
        return result

    def verified(self, t, before, after):
        return (
            not after['violation']
            and equivalent_policy(after.get('policy'), before['corrected'])
        )

    def repair(self, t, snapshot):
        return self.c['iam'].update_assume_role_policy(RoleName=t['id'], PolicyDocument=json.dumps(snapshot['corrected']))

def lambda_handler(event, context):
    from cspm_common.runtime import lambda_handler as run
    return run(event, context)
