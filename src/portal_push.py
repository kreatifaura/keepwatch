#!/usr/bin/env python3
"""Send the latest signed Keepwatch snapshot to the Keepwatch Portal.

Runs as the unprivileged keepwatch-portal user. It can read only the published
envelope and its own configuration, makes one outbound HTTPS request per run
over IPv4 with strict certificate verification, and never applies anything it
receives. See docs/portal-snapshot-contract.md.
"""

import base64
import http.client
import json
import socket
import ssl
import sys
import time
import urllib.parse

from pathlib import Path

CONFIG_PATH = Path("/etc/keepwatch/portal-push.json")
ENVELOPE_PATH = Path("/var/lib/keepwatch-portal-feed/envelope.json")

MAX_CONFIG = 4096
MAX_ENVELOPE = 2 * 1024 * 1024
MAX_RESPONSE = 65536
MAX_AGE = 120
TIMEOUT = 10
USER_AGENT = "keepwatch-portal-push/1"


class PushError(Exception):
    """Raised when the snapshot was not delivered."""


class IPv4HTTPSConnection(http.client.HTTPSConnection):
    """HTTPS that connects over IPv4 only, keeping SNI and hostname checks."""

    def connect(self):
        infos = socket.getaddrinfo(
            self.host, self.port, socket.AF_INET, socket.SOCK_STREAM
        )

        if not infos:
            raise OSError("no IPv4 address")

        sock = socket.create_connection(
            infos[0][4], self.timeout
        )

        try:
            self.sock = self._context.wrap_socket(
                sock, server_hostname=self.host
            )
        except Exception:
            sock.close()
            raise


def tls_context(cafile=None):
    context = ssl.create_default_context(cafile=cafile)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def read_bounded(path, limit):
    try:
        with open(path, "rb") as handle:
            raw = handle.read(limit + 1)
    except OSError:
        raise PushError("unreadable " + path.name)

    if len(raw) > limit:
        raise PushError(path.name + " too large")

    return raw


def load_config(path=CONFIG_PATH):
    try:
        data = json.loads(read_bounded(path, MAX_CONFIG).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise PushError("invalid configuration")

    url = data.get("url") if isinstance(data, dict) else None

    if not isinstance(url, str):
        raise PushError("invalid configuration")

    parts = urllib.parse.urlsplit(url)

    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username or parts.password
        or parts.query or parts.fragment
    ):
        raise PushError("url must be plain https")

    return parts


def envelope_age(raw, now):
    """Age of the snapshot from its payload, without trusting anything else."""
    try:
        envelope = json.loads(raw.decode("ascii"))
        payload = json.loads(
            base64.b64decode(envelope["payload"], validate=True)
        )
        generated = float(payload["generated_at"])
    except (UnicodeDecodeError, ValueError, KeyError, TypeError):
        raise PushError("malformed envelope")

    return now - generated


def post(parts, body, context, connection_class=IPv4HTTPSConnection):
    connection = connection_class(
        parts.hostname, parts.port or 443,
        timeout=TIMEOUT, context=context,
    )

    try:
        connection.request(
            "POST", parts.path or "/", body=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": USER_AGENT,
            },
        )
        response = connection.getresponse()
        raw = response.read(MAX_RESPONSE + 1)
        status = response.status
    except (OSError, http.client.HTTPException, ssl.SSLError):
        raise PushError("delivery failed")
    finally:
        connection.close()

    if len(raw) > MAX_RESPONSE:
        raise PushError("response too large")

    try:
        reply = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        reply = {}

    if not isinstance(reply, dict):
        reply = {}

    return status, reply


def run(now=None, config_path=CONFIG_PATH, envelope_path=ENVELOPE_PATH,
        context=None, connection_class=IPv4HTTPSConnection):
    now = time.time() if now is None else now
    parts = load_config(config_path)
    body = read_bounded(envelope_path, MAX_ENVELOPE)

    if envelope_age(body, now) > MAX_AGE:
        raise PushError("snapshot stale; not sent")

    status, reply = post(
        parts, body, context or tls_context(), connection_class
    )

    reason = reply.get("reason")

    if status == 200 and reply.get("accepted") is True:
        proposals = reply.get("proposals")
        return "accepted seq {} ({} proposals ignored until M3)".format(
            reply.get("seq"),
            len(proposals) if isinstance(proposals, list) else 0,
        )

    if status == 200 and reason == "duplicate":
        return "duplicate; already accepted"

    raise PushError("rejected: HTTP {} {}".format(
        status, reason if isinstance(reason, str) else "unknown"
    )[:120])


def main():
    try:
        message = run()
    except PushError as exc:
        print("Keepwatch portal push: " + str(exc), file=sys.stderr)
        return 1

    print("Keepwatch portal push: " + message)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
