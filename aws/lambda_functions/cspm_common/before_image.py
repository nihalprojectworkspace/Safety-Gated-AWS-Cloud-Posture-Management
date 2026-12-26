"""Versioned mutation settings only, bounded to 8 KiB; never secret content/tags."""
import json
from .state import digest, now


def capture(policy, snapshot):
    fields = {'iam_key':('key',), 'role_trust':('policy',), 'secret_policy':('policy',)}[policy]
    def clean(value):
        if isinstance(value,dict):
            return {key:clean(item) for key,item in value.items() if key in
                ('AccessKeyId','Status','CreateDate','Version','Statement','Effect','Principal','AWS','Service','Federated','Action','Resource')}
        if isinstance(value,list): return [clean(item) for item in value[:100]]
        if isinstance(value,str): return value[:512]
        return value if isinstance(value,(bool,int,type(None))) else str(value)[:512]
    settings={key:clean(snapshot[key]) for key in fields if key in snapshot}
    result={'schema_version':1,'control':policy,'captured_at':now(),'settings':settings,
            'source_settings_sha256':digest({key:snapshot.get(key) for key in fields}),
            'limitations':'Whitelisted settings; strings/lists bounded; not an automatic restoration payload'}
    if len(json.dumps(result).encode()) > 8192:
        result['settings']={}; result['limitations']='Settings omitted: 8 KiB privacy/size budget exceeded; hash retained'
    return result
