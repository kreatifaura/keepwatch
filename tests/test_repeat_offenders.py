import gzip
import ipaddress
from datetime import date
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest


CANDIDATES = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/repeat-offenders.py'))['candidates']


def event(day, seconds, ip, action='Ban', jail='sshd'):
    return '2026-12-{:02} 10:00:{:02},000 fail2ban.actions [1]: NOTICE [{}] {} {}\n'.format(
        day, seconds, jail, action, ip)


class RepeatOffendersTest(unittest.TestCase):
    def test_reads_rotations_deduplicates_and_excludes_untrusted_evidence(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            current = root / 'fail2ban.log'
            rotated = root / 'fail2ban.log.1.gz'
            repeat_ip = '195.178.110.217'
            repeated = event(4, 0, repeat_ip)
            current.write_text(repeated + event(5, 0, repeat_ip) + event(6, 0, repeat_ip) + event(6, 1, repeat_ip))
            with gzip.open(rotated, 'wt') as log:
                log.write(repeated + event(4, 1, repeat_ip))
                for day in (4, 5, 6):
                    for second in (0, 1):
                        log.write(event(day, second, '172.20.1.4'))
                        log.write(event(day, second, '224.0.0.1'))
                        log.write(event(day, second, '92.118.39.14'))
                        log.write(event(day, second, '92.118.39.77', action='Unban'))
                        log.write(event(day, second, '193.32.162.84', jail='other'))
                log.write(event(1, 0, repeat_ip) + event(7, 0, repeat_ip))
            result = CANDIDATES([current, rotated], date(2026, 12, 6), 3, 3, 5,
                                [ipaddress.IPv4Network('92.118.39.0/24')])
            self.assertEqual(result, [{
                'ip': repeat_ip, 'distinct_days': 3, 'ban_events': 5,
                'first_seen': '2026-12-04', 'last_seen': '2026-12-06',
            }])

    def test_short_burst_does_not_qualify(self):
        with TemporaryDirectory() as directory:
            log = Path(directory) / 'fail2ban.log'
            log.write_text(''.join(event(6, second, '209.99.190.186') for second in range(12)))
            self.assertEqual(CANDIDATES([log], date(2026, 12, 6), 30, 3, 5, []), [])
