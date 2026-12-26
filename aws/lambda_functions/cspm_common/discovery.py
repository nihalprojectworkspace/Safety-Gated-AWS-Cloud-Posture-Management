"""Targeted event routing and resumable, one-page inventory dispatch."""
import json
import time
import uuid
from .state import digest
from botocore.exceptions import ClientError


def _cspm_role(role):
    """Exclude AWS service roles and roles created by this CSPM deployment."""
    return (role.get('Path', '').startswith('/aws-service-role/') or
            role.get('RoleName', '').startswith('cspm-'))


def _cspm_role_target(target):
    arn = target.get('arn', '')
    role_part = arn.split(':role/', 1)[1] if ':role/' in arn else ''
    return (role_part.startswith('aws-service-role/') or
            target.get('id', '').startswith('cspm-'))


def event_targets(adapter, event):
    d=event.get('detail', {}); p=d.get('requestParameters') or {}; r=d.get('responseElements') or {}
    policy=adapter.policy
    if policy=='iam_key':
        user=p.get('userName') or (r.get('accessKey') or {}).get('userName') or (d.get('userIdentity') or {}).get('userName')
        if not user: return
        identity=adapter.c['iam'].get_user(UserName=user)['User']['Arn']
        key=p.get('accessKeyId') or (r.get('accessKey') or {}).get('accessKeyId')
        keys=[{'AccessKeyId':key}] if key else adapter.c['iam'].list_access_keys(UserName=user).get('AccessKeyMetadata', [])
        for row in keys:
            yield {'id':row['AccessKeyId'],'user':user,'arn':identity+'/access-key/'+row['AccessKeyId']}
    elif policy=='role_trust' and p.get('roleName'):
        role=adapter.c['iam'].get_role(RoleName=p['roleName'])['Role']
        if _cspm_role(role): return
        yield {'id':role['RoleName'],'arn':role['Arn']}
    elif policy=='secret_policy' and (p.get('secretId') or r.get('arn')):
        secret=adapter.c['secretsmanager'].describe_secret(SecretId=p.get('secretId') or r['arn'])
        yield {'id':secret['ARN'],'arn':secret['ARN']}


def inventory_page(adapter, cursor):
    policy=adapter.policy; token=cursor.get('token'); args={}
    if policy in ('iam_key','role_trust'):
        if token: args['Marker']=token
        args['MaxItems']=25
        page=getattr(adapter.c['iam'],'list_users' if policy=='iam_key' else 'list_roles')(**args)
        targets=[]
        for item in page.get('Users' if policy=='iam_key' else 'Roles',[]):
            if policy=='role_trust' and not _cspm_role(item): targets.append({'id':item['RoleName'],'arn':item['Arn']})
            else:
                for key in adapter.c['iam'].list_access_keys(UserName=item['UserName']).get('AccessKeyMetadata',[]):
                    targets.append({'id':key['AccessKeyId'],'user':item['UserName'],'arn':item['Arn']+'/access-key/'+key['AccessKeyId']})
        return targets,page.get('Marker') if page.get('IsTruncated') else None
    if token: args['NextToken']=token
    if policy != 'secret_policy':
        raise ValueError('Unsupported active policy')
    args['MaxResults']=25
    page=adapter.c['secretsmanager'].list_secrets(**args)
    targets=[{'id':r['ARN'],'arn':r['ARN']} for r in page.get('SecretList',[])]
    return targets,page.get('NextToken')


def scan_page(adapter, store, client, function, event, source, context):
    key=event.get('discovery_id') or 'DISCOVERY#'+adapter.policy+'#'+digest(event)
    existing = store.get(key)
    job=existing or {'record_id':key,'stage':'inventory','cursor':{},'source':source,'expires_at':int(time.time())+604800}
    if job['stage']=='done': return {'completed':True}
    persisted = existing is not None
    def save():
        nonlocal persisted
        version = int(job.get('discovery_version', 0))
        job['discovery_version'] = version + 1
        operation = store.put(job, 'discovery_version = :v' if persisted else 'attribute_not_exists(record_id)', {':v':version} if persisted else None)
        store.transact([operation])
        persisted = True
    if 'targets' not in job:
        if job['stage']=='inventory':
            targets,token=inventory_page(adapter,job['cursor']); continuation={'token':token} if token else None
        else:
            args={'TableName':store.table,'IndexName':'open-policy','KeyConditionExpression':'policy_state = :p','ExpressionAttributeValues':store.encode({':p':adapter.policy+'#OPEN'}),'Limit':25}
            if job['cursor']: args['ExclusiveStartKey']=job['cursor']
            page=store.client.query(**args)
            rows=[{k:store.des.deserialize(v) for k,v in raw.items()} for raw in page.get('Items',[])]
            targets=[r['candidate']['target'] for r in rows
                     if r.get('candidate',{}).get('target') and
                     (policy != 'role_trust' or not _cspm_role_target(r['candidate']['target']))]
            continuation=page.get('LastEvaluatedKey')
        job.update(targets=targets,offset=0,next_cursor=continuation);save()
    while int(job['offset'])<len(job['targets']):
        if context and context.get_remaining_time_in_millis()<20000: break
        target=job['targets'][int(job['offset'])]
        result=client.invoke(FunctionName=function,InvocationType='Event',Payload=json.dumps({'target':target,'source':job['source']}).encode())
        if result['StatusCode']!=202: raise RuntimeError('Candidate dispatch rejected')
        job['offset']=int(job['offset'])+1;save()
    if int(job['offset'])==len(job['targets']):
        continuation=job.pop('next_cursor');job.pop('targets');job.pop('offset')
        if continuation: job['cursor']=continuation
        else: job.update(stage='open' if job['stage']=='inventory' else 'done',cursor={})
        save()
    if job['stage']!='done':
        result=client.invoke(FunctionName=function,InvocationType='Event',Payload=json.dumps({'discovery_id':key}).encode())
        if result['StatusCode']!=202: raise RuntimeError('Continuation dispatch rejected')
    return {'discovery_id':key,'stage':job['stage']}
