"""Registry only; service implementations live in their playbook directories."""
from iam_remediation.iam_key_remediation import Adapter as IamKeyAdapter
from role_trust_remediation.role_trust_remediation import Adapter as RoleTrustAdapter
from secrets_manager_remediation.secret_policy_remediation import Adapter as SecretPolicyAdapter

REGISTRY = {
    "iam_key": IamKeyAdapter,
    "role_trust": RoleTrustAdapter,
    "secret_policy": SecretPolicyAdapter,
}

def Adapter(policy, clients, config, account, region):
    return REGISTRY[policy](policy, clients, config, account, region)
