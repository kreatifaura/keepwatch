#!/usr/bin/env python3
"""Report recurring SSH bans from Fail2Ban logs without changing firewall state."""

import argparse
from collections import defaultdict
from datetime import date, timedelta
import gzip
import ipaddress
import json
from pathlib import Path
import re

BAN = re.compile(
    r'^(?P<stamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:[,.]\d+)?)\s+'
    r'.*?\[sshd\]\s+Ban\s+(?P<ip>\S+)\s*$'
)


def candidates(paths, today, days, min_days, min_bans, exclusions):
    first_day = today - timedelta(days=days - 1)
    events = defaultdict(set)
    for path in paths:
        opener = gzip.open if path.suffix == '.gz' else open
        with opener(path, 'rt', encoding='utf-8', errors='replace') as log:
            for line in log:
                match = BAN.match(line)
                if not match:
                    continue
                stamp, raw_ip = match.group('stamp', 'ip')
                try:
                    day = date.fromisoformat(stamp[:10])
                    ip = ipaddress.IPv4Address(raw_ip)
                except ValueError:
                    continue
                if not first_day <= day <= today or not ip.is_global or ip.is_multicast:
                    continue
                if any(ip in network for network in exclusions):
                    continue
                # Log rotation can leave the same record in two input files.
                events[ip].add(stamp)

    report = []
    for ip, stamps in events.items():
        seen_days = sorted({stamp[:10] for stamp in stamps})
        if len(seen_days) >= min_days and len(stamps) >= min_bans:
            report.append({
                'ip': str(ip),
                'distinct_days': len(seen_days),
                'ban_events': len(stamps),
                'first_seen': seen_days[0],
                'last_seen': seen_days[-1],
            })
    return sorted(report, key=lambda row: (-row['distinct_days'], -row['ban_events'], row['ip']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--log', type=Path, action='append', help='Log file or .gz archive; repeat to select files')
    parser.add_argument('--days', type=int, default=30)
    parser.add_argument('--min-days', type=int, default=3)
    parser.add_argument('--min-bans', type=int, default=5)
    parser.add_argument('--exclude', action='append', default=[], metavar='IP_OR_CIDR',
                        help='Skip a trusted or already permanently blocked address; repeat as needed')
    parser.add_argument('--json', action='store_true', help='Print structured proposals for review')
    args = parser.parse_args()
    if not 1 <= args.min_days <= args.days <= 365 or args.min_bans < 1:
        parser.error('require 1 <= min-days <= days <= 365 and min-bans >= 1')
    try:
        exclusions = [ipaddress.IPv4Network(value) for value in args.exclude]
    except ValueError:
        parser.error('--exclude must be an IPv4 address or CIDR')
    paths = args.log or sorted(path for path in Path('/var/log').glob('fail2ban.log*') if path.is_file())
    if not paths:
        parser.error('no Fail2Ban log files found; check the jail log target or pass --log')
    try:
        report = candidates(paths, date.today(), args.days, args.min_days, args.min_bans, exclusions)
    except (OSError, EOFError) as exc:
        parser.exit(1, 'Could not read complete Fail2Ban history: {}\n'.format(exc))
    if args.json:
        print(json.dumps(report, indent=2))
    elif report:
        print('Days  Bans  First seen  Last seen   IP')
        for row in report:
            print('{distinct_days:>4}  {ban_events:>4}  {first_seen}  {last_seen}  {ip}'.format(**row))
    else:
        print('No repeat SSH ban candidates met the thresholds.')


if __name__ == '__main__':
    main()
