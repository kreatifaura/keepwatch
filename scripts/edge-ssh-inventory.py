#!/usr/bin/env python3
"""Read-only inventory for the edge, ingress and SSH reviews.

Run as root on the monitored host:  sudo /usr/bin/python3 -I -B edge-ssh-inventory.py

It changes nothing: no writes, restarts or reloads. It prints configuration
facts and aggregate request rates only. It never prints key material,
credentials, header values or client IP addresses; values under secret-like
configuration keys are replaced with <redacted>. Review the output before
sharing it anyway.
"""

import collections
import datetime
import json
import os
import re
import subprocess
import sys

TRAEFIK_DIR = "/opt/pangolin/config/traefik"
ACCESS_LOG = TRAEFIK_DIR + "/logs/access.json"
ACCESS_LINES = 200000
SSHD_KEYS = (
    "port", "listenaddress", "addressfamily", "permitrootlogin",
    "passwordauthentication", "kbdinteractiveauthentication",
    "challengeresponseauthentication", "pubkeyauthentication",
    "authenticationmethods", "permitemptypasswords", "usepam",
    "gssapiauthentication", "hostbasedauthentication", "maxauthtries",
    "maxsessions", "maxstartups", "logingracetime", "clientaliveinterval",
    "clientalivecountmax", "allowusers", "allowgroups", "denyusers",
    "denygroups", "x11forwarding", "allowtcpforwarding",
    "allowagentforwarding", "allowstreamlocalforwarding", "gatewayports",
    "permittunnel", "permituserenvironment", "loglevel", "kexalgorithms",
    "ciphers", "macs", "hostkeyalgorithms", "pubkeyacceptedalgorithms",
    "casignaturealgorithms", "requiredrsasize", "authorizedkeysfile",
    "trustedusercakeys", "authorizedprincipalsfile", "strictmodes",
)
SECRET = re.compile(
    r"(pass|secret|token|key|email|user|auth|cert|credential|salt|dsn|"
    r"webhook|apikey|bearer|private)", re.I)


def section(title):
    print("\n=== " + title + " ===")


def run(arguments, timeout=20):
    try:
        result = subprocess.run(
            arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, timeout=timeout,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError) as exc:
        return None, type(exc).__name__
    return result.returncode, result.stdout


def show(arguments, limit=200):
    code, output = run(arguments)
    print("$ " + " ".join(arguments) + ("" if code == 0 else
                                        "  [exit %s]" % code))
    lines = (output or "").splitlines()
    for line in lines[:limit]:
        print("  " + line)
    if len(lines) > limit:
        print("  ... %d more lines" % (len(lines) - limit))


def ssh_review():
    section("SSH daemon: effective settings")
    code, output = run(["sshd", "-T"])
    if code != 0:
        print("  sshd -T unavailable")
    else:
        values = collections.defaultdict(list)
        for line in output.splitlines():
            key, _, value = line.partition(" ")
            if key in SSHD_KEYS:
                values[key].append(value)
        for key in SSHD_KEYS:
            if key in values:
                print("  %s %s" % (key, " | ".join(values[key])))
    section("SSH packages, crypto policy and config fragments")
    show(["rpm", "-q", "openssh-server", "openssh", "crypto-policies"])
    show(["update-crypto-policies", "--show"])
    show(["ls", "-l", "/etc/ssh/sshd_config.d"])
    show(["systemctl", "is-active", "sshd", "fail2ban"])
    section("SSH host keys (type and size only)")
    for name in sorted(os.listdir("/etc/ssh")):
        if name.startswith("ssh_host_") and name.endswith(".pub"):
            code, output = run(["ssh-keygen", "-l", "-f",
                                os.path.join("/etc/ssh", name)])
            parts = (output or "").split()
            print("  %s: %s" % (name, " ".join([parts[0], parts[-1]])
                                if code == 0 and len(parts) >= 2
                                else "unreadable"))
    section("Authorized keys (counts by type and options; no keys)")
    for user, home in (("root", "/root"), ("opc", "/home/opc")):
        path = os.path.join(home, ".ssh", "authorized_keys")
        try:
            with open(path, encoding="utf-8", errors="replace") as stream:
                lines = [line.strip() for line in stream
                         if line.strip() and not line.startswith("#")]
        except OSError as exc:
            print("  %s: %s" % (user, type(exc).__name__))
            continue
        kinds = collections.Counter()
        with_options = 0
        for line in lines:
            fields = line.split()
            match = next((f for f in fields if re.fullmatch(
                r"(ssh|ecdsa|sk)-[A-Za-z0-9@.-]+", f)), "unknown")
            kinds[match] += 1
            if fields and fields[0] != match:
                with_options += 1
        print("  %s: %d keys %s; %d with options" % (
            user, len(lines), dict(kinds), with_options))


def host_review():
    section("Listening sockets")
    show(["ss", "-H", "-tulnp"])
    section("Firewalld")
    show(["firewall-cmd", "--state"])
    show(["firewall-cmd", "--get-active-zones"])
    code, output = run(["firewall-cmd", "--get-active-zones"])
    zones = [line for line in (output or "").splitlines()
             if line and not line.startswith(" ")] if code == 0 else []
    for zone in zones:
        show(["firewall-cmd", "--zone=" + zone, "--list-all"])
    show(["firewall-cmd", "--direct", "--get-all-rules"])
    section("nftables (tables, chains with policy, set sizes)")
    code, output = run(["nft", "-j", "list", "ruleset"], timeout=30)
    try:
        items = json.loads(output)["nftables"] if code == 0 else []
    except (ValueError, KeyError, TypeError):
        items = []
    for item in items:
        if "table" in item:
            t = item["table"]
            print("  table %s %s" % (t.get("family"), t.get("name")))
        elif "chain" in item:
            c = item["chain"]
            print("    chain %s/%s hook=%s policy=%s" % (
                c.get("table"), c.get("name"), c.get("hook", "-"),
                c.get("policy", "-")))
        elif "set" in item:
            s = item["set"]
            print("    set %s/%s type=%s elements=%d" % (
                s.get("table"), s.get("name"), s.get("type"),
                len(s.get("elem", []))))
    section("Containers and published ports")
    show(["docker", "ps", "--format",
          "{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"])
    section("Cloud tooling")
    show(["sh", "-c", "command -v oci || echo 'oci CLI not installed'"])


def redact(text):
    """Redact values under secret-like keys, including nested blocks."""
    out = []
    block = None  # indentation of an open secret-like block
    for line in text.splitlines():
        indent = len(line) - len(line.lstrip(" -"))
        if block is not None:
            if line.strip() and indent <= block:
                block = None
            else:
                out.append(" " * indent + "<redacted>" if line.strip() else line)
                continue
        match = re.match(r"^(\s*-?\s*)([A-Za-z0-9_.-]+)(\s*:)(\s*)(.*)$", line)
        if match and SECRET.search(match.group(2)):
            value = match.group(5).strip()
            if value and not value.startswith("#"):
                line = match.group(1) + match.group(2) + ": <redacted>"
            else:
                block = indent
        out.append(line)
    return "\n".join(out)


def traefik_review():
    section("Traefik image")
    show(["docker", "inspect", "traefik", "--format",
          "{{.Config.Image}} {{.HostConfig.NetworkMode}}"])
    show(["docker", "inspect", "gerbil", "--format",
          "{{.Config.Image}} {{range $p, $b := .HostConfig.PortBindings}}"
          "{{$p}}->{{range $b}}{{.HostIp}}:{{.HostPort}} {{end}}{{end}}"])
    for name in ("traefik_config.yml", "dynamic_config.yml"):
        section("Traefik %s (secret-like values redacted)" % name)
        path = os.path.join(TRAEFIK_DIR, name)
        try:
            with open(path, encoding="utf-8", errors="replace") as stream:
                text = stream.read(262144)
        except OSError as exc:
            print("  " + type(exc).__name__)
            continue
        for line in redact(text).splitlines():
            print("  " + line)
    section("Traefik other config files")
    show(["find", TRAEFIK_DIR, "-maxdepth", "2", "-type", "f",
          "-not", "-path", "*/logs/*", "-printf", "%M %u:%g %s %p\n"])


def rates():
    section("Access log: per-router request rates (no client addresses)")
    try:
        with open(ACCESS_LOG, "rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - 64 * 1024 * 1024))
            tail = stream.read(64 * 1024 * 1024).splitlines()
            if size > 64 * 1024 * 1024:
                tail = tail[1:]
            lines = tail[-ACCESS_LINES:]
    except OSError as exc:
        print("  " + type(exc).__name__)
        return
    per_router = collections.Counter()
    statuses = collections.defaultdict(collections.Counter)
    router_second = collections.Counter()
    client_minute = collections.Counter()
    client_second = collections.Counter()
    clients = collections.defaultdict(set)
    first = last = None
    for raw in lines:
        try:
            entry = json.loads(raw)
            stamp = datetime.datetime.fromisoformat(re.sub(
                r"(\.\d{6})\d+", r"\1", entry["StartUTC"]
            ).replace("Z", "+00:00")).timestamp()
            router = str(entry.get("RouterName") or "-")[:80]
            client = str(entry.get("ClientHost") or "-")
            status = int(entry["DownstreamStatus"])
        except (ValueError, KeyError, TypeError):
            continue
        first = stamp if first is None else min(first, stamp)
        last = stamp if last is None else max(last, stamp)
        per_router[router] += 1
        statuses[router][status // 100 * 100 if status != 429 else 429] += 1
        router_second[(router, int(stamp))] += 1
        client_minute[(router, client, int(stamp // 60))] += 1
        client_second[(router, client, int(stamp))] += 1
        clients[router].add(client)
    if first is None:
        print("  no parsable records")
        return
    print("  records %d over %.1f hours" % (sum(per_router.values()),
                                           (last - first) / 3600))
    print("  sample UTC: %s to %s" % tuple(
        datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).isoformat()
        for stamp in (first, last)
    ))
    print("  HTTP 429 responses in sample: %d" % sum(
        counts[429] for counts in statuses.values()
    ))

    def peak(counter, router, fraction=1.0):
        values = sorted(v for k, v in counter.items() if k[0] == router)
        if not values:
            return 0
        return values[min(len(values) - 1, int(fraction * len(values)))]
    print("  router | requests | distinct sources | statuses | "
          "router peak req/s | per-source peak req/s | "
          "per-source req/min p99 / max")
    for router, total in per_router.most_common(40):
        print("  %s | %d | %d | %s | %d | %d | %d / %d" % (
            router, total, len(clients[router]),
            dict(sorted(statuses[router].items())),
            peak(router_second, router), peak(client_second, router),
            peak(client_minute, router, 0.99), peak(client_minute, router)))


def main():
    if os.geteuid() != 0:
        sys.exit("run with sudo; nothing is changed")
    print("Read-only edge and SSH inventory; nothing is changed.")
    print("Host time: " + datetime.datetime.now().astimezone().isoformat())
    ssh_review()
    host_review()
    traefik_review()
    rates()
    print("\nDone. Review the output for anything sensitive before sharing.")


if __name__ == "__main__":
    main()
