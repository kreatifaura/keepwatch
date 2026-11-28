# Keepwatch — Infrastructure Baseline

## Purpose

Establish the current infrastructure and security
baseline before implementing new security controls.

## Target environment

- Oracle Cloud Infrastructure
- Oracle Linux 9
- Pangolin / Gerbil / Traefik
- Keepwatch

## 1. Check Keepwatch service

```bash
sudo systemctl show keepwatch \
  -p FragmentPath \
  -p ExecStart \
  -p User \
  -p Group \
  -p WorkingDirectory \
  --no-pager -l
```

## 2. Check Keepwatch files

```bash
sudo ls -lah \
  /opt/keepwatch \
  /etc/keepwatch \
  /var/lib/keepwatch
```

## 3. Check running containers

```bash
sudo docker ps --format \
'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
```

## 4. Check Traefik mounts and logging

```bash
sudo docker inspect traefik \
  --format '{{range .Mounts}}{{println .Source "->" .Destination}}{{end}}'

sudo docker inspect traefik \
  --format '{{json .HostConfig.LogConfig}}'
```

## 5. Check network exposure

```bash
sudo firewall-cmd --list-all
sudo ss -tulnp
```

## 6. Check host resources

```bash
nproc
free -h
df -h /
uptime
```

## Verification

- Keepwatch runs as a non-root user.
- Required containers are operational.
- No unintended container ports are published.
- Sufficient disk and memory capacity is available.

## Rollback

Not required. All commands are read-only.

## Security notes

Do not commit diagnostic outputs containing credentials,
private keys, tokens or sensitive infrastructure details.

