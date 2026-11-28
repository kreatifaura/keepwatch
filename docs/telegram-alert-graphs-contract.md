# Telegram alert graphs: construction contract

Status: renderer and durable photo delivery constructed locally for the next
Keepwatch feature release. No production photo delivery is enabled by this
document.

## Scope

Keep the existing durable `sendMessage` text alert as the primary notification.
Add a chart only for Security and Traffic metric incidents whose numeric samples
are available. Authentication, backup, credential, UniFi, coverage, and operator
alerts remain text-only until their own data and privacy contracts are defined.
The daily report may attach a separate 24-hour overview after the incident
path works; its text report remains complete on its own.

## Data and presentation

Security and Traffic retain a bounded 60-minute
`recent_samples` window in their existing state files. Each row contains only
allowlisted numeric metrics, time, and a gap marker. At most 121 rows survive;
the primary text alert retains its original durable delivery path. Eligible
metric transitions now create a separate, bounded supplemental photo intent.

- Incident charts show the most recent 60 minutes, including the incident
  onset when it falls inside that window. A longer incident is labelled as a
  60-minute excerpt. Daily overview charts use the preceding 24 hours.
- Security values use the units in `notifications.SECURITY_METRICS`; Traffic
  values use `notifications.TRAFFIC_METRICS`. Chart labels are fixed catalogue
  strings. No IP address, username, URL, token, or raw log line appears in an
  image, filename, caption, or renderer error.
- Time labels use Asia/Singapore (UTC+08:00), matching existing notifications.
  The chart states its start/end and sample count. Missing, invalid, or stale
  samples produce visible gaps; they are never interpolated as zero. If fewer
  than two valid points remain, omit the chart.
- Threshold lines come only from the validated metric rule used by the text
  alert. The caption includes metric, unit, window, sample count, incident
  level, and a note when coverage is partial. The original text already gives
  the observed value and thresholds for accessibility.

## Delivery and resource bounds

- The selected renderer uses only Python 3.9 standard-library `struct` and
  `zlib`, so it needs no package or network dependency. It renders a 640 × 320
  RGB PNG from at most 121 points and rejects output above 256 KiB. Chart
  labels and accessible units belong in the existing text and future caption;
  the PNG contains no raw identifiers. Do not fetch fonts or resources at
  runtime. Bound input samples,
  dimensions, image bytes, render time, and temporary-file lifetime before
  processing. Reject non-finite values and unbounded labels.
- Preserve the text outbox and its `sending`/`accepted` semantics. A photo is
  supplemental work with its own bounded intent and acceptance record; an
  interrupted send may be retried and may duplicate. Never mark the text alert
  undelivered because a photo fails.
- Rendering failure, missing samples, Telegram photo rejection, or uncertain
  photo acceptance leaves the existing text alert intact and records a bounded
  non-secret reason. Never put exception text in the notification.
- Gate the implementation with deterministic chart/delivery tests and genuine
  disposable-Linux rendering tests. Release packaging and production activation
  require a separately reviewed artifact and rollout.

The renderer has deterministic portable tests and a real PNG encode/decode
round trip in network-isolated disposable Linux. The local delivery path uses
an eight-entry photo outbox, renders in memory, sends text first, tracks photo
acceptance and ambiguous retries independently, and exposes only allowlisted
failure reasons. The clean-commit portable gate passes all 1,783 tests with
twenty-six genuine-Linux tests skipped. The genuine disposable-
Linux gate passes twenty-six tests with networking disabled and the repository
mounted read-only, including real PNG round trip and durable photo acceptance
using a Telegram command double. Reproducible packaging and separately
approved production activation remain outstanding.
