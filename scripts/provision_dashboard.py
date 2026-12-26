"""Provision a salted verifier offline. Password is read only from the hidden prompt."""
import argparse
import base64
import getpass
import hashlib
import json
import os
import secrets
from pathlib import Path


def verifier(password, salt=None):
    if not 6 <= len(password) <= 256: raise ValueError('Use a unique random password of 6–256 characters')
    salt = salt or secrets.token_bytes(32)
    encode=lambda data:base64.urlsafe_b64encode(data).decode().rstrip('=')
    derived=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,100000,32)
    return 'pbkdf2_sha256$100000$'+encode(salt)+'$'+encode(derived)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True,help='Private *.tfvars.json outside tracked source, e.g. tools/tmp/dashboard.tfvars.json')
    parser.add_argument('--overwrite','-f',action='store_true',help='Overwrite existing output file')
    parser.add_argument('--password-env',help='Read password from specified environment variable')
    args=parser.parse_args()
    if not args.output.endswith('.tfvars.json'): raise SystemExit('Output must use the ignored .tfvars.json extension')
    if args.password_env:
        password = os.environ.get(args.password_env, '')
        if not password: raise SystemExit(f'Environment variable {args.password_env} is empty or not set')
    else:
        password=getpass.getpass('New dashboard password (hidden): ')
        if password!=getpass.getpass('Confirm password (hidden): '): raise SystemExit('Passwords differ')
    path=Path(args.output)
    if path.exists() and not args.overwrite: raise SystemExit('Output already exists; use --overwrite to update')
    path.parent.mkdir(parents=True,exist_ok=True)
    mode = 'w' if args.overwrite else 'x'
    with path.open(mode,encoding='utf-8') as output: json.dump({'dashboard_password_verifier':verifier(password)},output)
    print('Verifier written to private output; password was not stored. Protect Terraform state as secret material.')
