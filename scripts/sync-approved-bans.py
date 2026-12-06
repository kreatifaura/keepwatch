#!/usr/bin/env python3
"""Pull operator-approved firewall additions. Preview is the default mode."""

import argparse
import base64
import binascii
import json
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

OPENSSL = '/usr/bin/openssl'
REQUEST_SCHEMA = 'guardian-ban-queue-request/1'
DELIVERY_SCHEMA = 'guardian-ban-queue-delivery/1'
ID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z')
SITE = re.compile(r'[a-z0-9-]{1,32}\Z')
IMPORT = runpy.run_path(str(Path(__file__).with_name('apply-ban-additions.py')))


def openssl(*args):
    return subprocess.run([OPENSSL, 'pkeyutl', *args], capture_output=True, timeout=5, check=True).stdout


def signature(payload, private_key):
    with TemporaryDirectory(prefix='ban-pull-') as directory:
        source = Path(directory) / 'payload'
        source.write_bytes(payload)
        return openssl('-sign', '-rawin', '-inkey', str(private_key), '-in', str(source))


def verify_delivery(response, public_key, site, nonce, now, verify_signature=openssl):
    try:
        payload = base64.b64decode(response['payload'], validate=True)
        proof = base64.b64decode(response['signature'], validate=True)
    except (KeyError, TypeError, binascii.Error) as exc:
        raise ValueError('Malformed signed delivery') from exc
    if len(proof) != 64 or len(payload) > 48000:
        raise ValueError('Invalid signed delivery size')
    with TemporaryDirectory(prefix='ban-delivery-') as directory:
        source = Path(directory) / 'payload'
        sigfile = Path(directory) / 'signature'
        source.write_bytes(payload)
        sigfile.write_bytes(proof)
        verify_signature('-verify', '-rawin', '-pubin', '-inkey', str(public_key),
                         '-in', str(source), '-sigfile', str(sigfile))
    delivery = json.loads(payload)
    if not isinstance(delivery, dict) or delivery.get('schema') != DELIVERY_SCHEMA:
        raise ValueError('Unrecognized signed delivery')
    expires = delivery.get('expires_at')
    if delivery.get('site') != site or delivery.get('nonce') != nonce or type(expires) is not int \
            or not now < expires <= now + 180:
        raise ValueError('Delivery does not match this request or has expired')
    if 'batch' not in delivery:
        raise ValueError('Missing batch in signed response')
    batch = delivery['batch']
    if batch is not None and (not isinstance(batch, dict) or not ID.fullmatch(str(batch.get('id', '')))):
        raise ValueError('Invalid batch identifier')
    return batch


def run(profile):
    config, ipset = IMPORT['PROFILES'][profile]
    settings = IMPORT['read_json'](config / 'ban-sync.json')
    mode = settings.get('mode', 'preview')
    if mode not in ('preview', 'apply'):
        raise ValueError('ban-sync mode must be preview or apply')
    excludes = settings.get('trusted_ips', [])
    if not isinstance(excludes, list) or not all(isinstance(value, str) for value in excludes):
        raise ValueError('trusted_ips must be an array of addresses or CIDRs')
    feed = IMPORT['read_json'](config / 'portal-feed.json')
    site = feed.get('host_id')
    if not isinstance(site, str) or not SITE.fullmatch(site):
        raise ValueError('Invalid local feed ID')
    app = Path('/opt/gml-guardian' if profile == 'guardian' else '/opt/keepwatch')
    push = runpy.run_path(str(app / 'portal_push.py'))
    url = push['load_config'](config / 'portal-push.json')._replace(path='/ban-queue')
    context = push['tls_context']()
    private_key = config / 'portal-feed.key'
    public_key = config / 'ban-sync-public.pem'

    def exchange(nonce, **request):
        record = {'schema': REQUEST_SCHEMA, 'site': site, 'nonce': nonce, 'at': int(time.time()), **request}
        raw = json.dumps(record, separators=(',', ':')).encode()
        envelope = json.dumps({
            'payload': base64.b64encode(raw).decode(),
            'signature': base64.b64encode(signature(raw, private_key)).decode(),
        }).encode()
        try:
            status, response = push['post'](url, envelope, context, push['IPv4HTTPSConnection'])
        except push['PushError'] as exc:
            raise ValueError('Ban queue connection failed') from exc
        if status != 200:
            raise ValueError('Ban queue request failed with HTTP {}'.format(status))
        return response

    nonce = secrets.token_hex(16)
    response = exchange(nonce, action='pull', mode=mode)
    batch = verify_delivery(response, public_key, site, nonce, time.time())
    if batch is None:
        return 'No approved ban batches pending'
    batch_id = batch['id']

    def receipt(status):
        result = exchange(secrets.token_hex(16), action='ack', id=batch_id, status=status)
        if result.get('ok') is not True:
            raise ValueError('Portal did not confirm batch receipt')

    trusted = IMPORT['trusted_networks'](config, excludes)
    try:
        addresses = IMPORT['review_additions'](batch, site, trusted)
    except ValueError:
        receipt('rejected')
        raise

    if mode == 'preview':
        receipt('previewed')
        return 'Previewed {} for {}: {}'.format(batch_id, site, ', '.join(addresses))
    try:
        IMPORT['add_entries'](ipset, addresses)
    except (ValueError, OSError, subprocess.TimeoutExpired):
        receipt('failed')
        raise
    receipt('applied')
    return 'Applied {} for {}: {}'.format(batch_id, site, ', '.join(addresses))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=IMPORT['PROFILES'], required=True)
    args = parser.parse_args()
    try:
        print(run(args.profile))
    except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError, RuntimeError) as exc:
        print('Approved ban delivery: {}'.format(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
