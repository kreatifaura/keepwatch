#!/usr/bin/env python3
"""Preview and optionally apply a reviewed Guardian Portal ban additions file."""

import argparse
import ipaddress
import json
from pathlib import Path
import subprocess

MAX_BYTES = 16384
MAX_ADDRESSES = 200
PROFILES = {
    'guardian': (Path('/etc/gml-guardian'), 'guardian-shared-block'),
    'keepwatch': (Path('/etc/keepwatch'), 'keepwatch-shared-block'),
}


def read_json(path):
    with path.open('rb') as source:
        raw = source.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError('JSON file exceeds the size limit: {}'.format(path))
    return json.loads(raw)


def review_additions(manifest, site, excluded):
    if not isinstance(manifest, dict) or manifest.get('schema') != 'guardian-ban-additions/1':
        raise ValueError('Expected an approved additions file from Guardian Portal')
    if not site or manifest.get('target_site') != site:
        raise ValueError('The batch destination does not match this host’s configured feed ID')
    addresses = manifest.get('addresses')
    if not isinstance(addresses, list) or not 1 <= len(addresses) <= MAX_ADDRESSES:
        raise ValueError('The batch must contain between 1 and {} addresses'.format(MAX_ADDRESSES))
    checked = []
    for address in addresses:
        if not isinstance(address, str):
            raise ValueError('Every entry must be an IPv4 address')
        ip = ipaddress.IPv4Address(address)
        if not ip.is_global or ip.is_multicast or any(ip in network for network in excluded):
            raise ValueError('Non-public or trusted address in batch: {}'.format(ip))
        checked.append(str(ip))
    if len(set(checked)) != len(checked):
        raise ValueError('Duplicate addresses in batch')
    return checked


def trusted_networks(config, exclusions):
    auth_path = config / 'auth.json'
    if auth_path.exists():
        auth = read_json(auth_path)
        known = auth.get('known_ssh_ips', [])
        if not isinstance(known, list) or not all(isinstance(value, str) for value in known):
            raise ValueError('Invalid known_ssh_ips setting')
        exclusions = [*exclusions, *known]
    return [ipaddress.ip_network(value, strict=False) for value in exclusions]


def firewall(*args):
    result = subprocess.run(
        ['/usr/bin/firewall-cmd', *args], text=True, capture_output=True, check=False, timeout=20,
    )
    if result.returncode != 0:
        raise ValueError(result.stderr.strip() or 'firewall-cmd failed')
    return result.stdout.strip()


def add_entries(ipset, addresses):
    variants = (('--permanent',), ())
    existing = {}
    for flags in variants:
        info = firewall(*flags, '--info-ipset=' + ipset)
        if not any(line.strip() == 'type: hash:ip' for line in info.splitlines()):
            raise ValueError('Expected a dedicated hash:ip set: {}'.format(ipset))
        if any('family=inet6' in line.strip().split() for line in info.splitlines()):
            raise ValueError('Expected an IPv4 set: {}'.format(ipset))
        existing[flags] = set(firewall(*flags, '--ipset=' + ipset, '--get-entries').split())

    for flags in variants:
        for address in addresses:
            if address not in existing[flags]:
                firewall(*flags, '--ipset=' + ipset, '--add-entry=' + address)
        final = set(firewall(*flags, '--ipset=' + ipset, '--get-entries').split())
        if not set(addresses) <= final:
            raise ValueError('Could not verify every entry in {}'.format(ipset))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', type=Path)
    parser.add_argument('--profile', choices=PROFILES, required=True)
    parser.add_argument('--exclude', metavar='IP_OR_CIDR', action='append', default=[],
                        help='Exclude an additional trusted address or range')
    parser.add_argument('--apply', action='store_true', help='Write to the dedicated shared firewall set')
    args = parser.parse_args()
    config, ipset = PROFILES[args.profile]
    try:
        feed = read_json(config / 'portal-feed.json')
        addresses = review_additions(read_json(args.file), feed.get('host_id'), trusted_networks(config, args.exclude))
        if args.apply:
            add_entries(ipset, addresses)
        action = 'Verified in running and saved sets' if args.apply else 'Preview'
        print('{} for {} in {}:'.format(action, feed['host_id'], ipset))
        for address in addresses:
            print(address)
    except (OSError, ValueError, AttributeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, '{}\n'.format(exc))


if __name__ == '__main__':
    main()
