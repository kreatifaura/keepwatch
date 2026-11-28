# Keepwatch — OCI Disk Cleanup

## Status

- Initial disk utilisation: 84%
- Current disk utilisation: 76%
- Target utilisation: 70%
- Environment: OCI Pangolin / Oracle Linux 9

## Completed: DNF cache cleanup

```bash
sudo dnf clean all
sudo du -sh /var/cache/dnf
df -h /
```

## Completed: VS Code Server cleanup

Inspect installed versions:

```bash
du -sh ~/.vscode-server/cli/servers/Stable-*
```

Check for running remote VS Code sessions:

```bash
ps -eo pid,etime,args | grep -E \
'vscode-server|server-main.js' | grep -v grep
```

Remove only confirmed obsolete server versions.
Preserve the current server and installed extensions.

Remove cached extension installers:

```bash
rm -rf ~/.vscode-server/data/CachedExtensionVSIXs
```

## Docker image review

```bash
sudo docker image ls
sudo docker image ls --filter dangling=true
sudo docker system df
sudo docker ps -a
```

## Completed: Tagged image cleanup

```bash
sudo docker image rm hello-world:latest
sudo docker image rm mariadb:latest
```

MariaDB 13.0 remains in production.

## Safety rules

- Do not remove active images.
- Retain suitable rollback images.
- Do not use forced image deletion.
- Do not prune Docker volumes.
- Verify database version compatibility.

## Verification

```bash
df -h /
sudo docker system df
sudo docker ps
```

## Rollback

Deleted registry images may be pulled again if
the relevant tag or digest is still available.

Obsolete VS Code Server versions can be downloaded
again by the Remote SSH client when required.

