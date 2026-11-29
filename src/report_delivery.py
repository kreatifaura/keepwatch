"""Durable daily delivery; retries never regenerate an already queued window."""
import argparse, fcntl, json, time
from pathlib import Path
import aggregates, daily_report, security
import report_corrections
ROOT=Path('/var/lib/keepwatch-daily-report')
def fit_message(message, limit=3900):
    """Bound message size while retaining priority information."""
    nl = chr(10)

    def units(text):
        return len(text.encode("utf-16-le")) // 2

    if units(message) <= limit:
        return message

    marker = "[Some report details omitted: message size limit]"

    lines = message.splitlines()

    # Remove individual inventory details before summaries.
    compact = [
        line for line in lines
        if not (
            line.startswith("  ")
            and ": " in line
            and not line.startswith("  LAN configuration:")
            and not line.startswith("  Device health:")
        )
    ]

    candidate = nl.join(compact + [marker])

    if units(candidate) <= limit:
        return candidate

    # Preserve the monitoring coverage section where possible.
    suffix = []

    if "MONITORING COVERAGE" in compact:
        index = compact.index("MONITORING COVERAGE")
        suffix = compact[index:]
        compact = compact[:index]

    if units(nl.join(suffix + [marker])) > limit:
        suffix = []

    kept = []

    for line in compact:
        candidate = nl.join(
            kept + [line, marker] + suffix
        )

        if units(candidate) > limit:
            break

        kept.append(line)

    result = nl.join(kept + [marker] + suffix)

    if units(result) > limit:
        result = marker[:max(0, limit)]

    return result


def run(now, root=ROOT, source=Path('/var/lib'), test=False):
    with (root/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        path=root/('test.json' if test else 'state.json')
        s=json.loads(path.read_text()) if path.exists() else {'outbox':[]}
        end=aggregates.boundary(now)
        dirty = False

        if test or (
            now-end >= 90
            and end > s.get('queued_end',0)
            and len(s['outbox']) < 7
        ):
            history = daily_report.historical_snapshot(
                source, aggregates.shift_boundary(end, -1), now
            )

            msg = daily_report.render(
                source, now, history=history
            ).replace(
                'REPORT PREVIEW',
                'TEST REPORT' if test
                else 'Daily Security Report',
                1,
            )

            msg = fit_message(msg)
            s['outbox'].append(msg)
            s['queued_end'] = end

            if not test:
                report_corrections.remember(
                    s, end, history, now
                )

            dirty = True

        if not test and s.get("correction_windows"):
            correction_changed = report_corrections.assess(
                s, source, now, fit_message
            )
            dirty = dirty or correction_changed

        if dirty:
            security.atomic_save(path,s)

        security.deliver(s,path)
        return not s['outbox']
if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--test-report',action='store_true'); a=p.parse_args()
    raise SystemExit(0 if run(time.time(),test=a.test_report) else 1)
