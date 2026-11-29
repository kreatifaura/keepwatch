"""Root-only publisher; precreated root-owned directory, no raw state export."""
import os, json, tempfile, time, re, stat
from pathlib import Path
ROOT=Path('/var/lib/keepwatch-report-feed')
TRAFFIC_CONFIG = Path("/etc/keepwatch/traffic.json")
ROTATION_STATE = Path("/var/lib/keepwatch-logrotate/status")
def publish(name, data):
    if name not in ('backup','logrotate'): raise ValueError('unknown feed')
    fd,tmp=tempfile.mkstemp(dir=ROOT)
    try:
        with os.fdopen(fd,'w') as f:
            os.fchmod(f.fileno(),0o640)
            json.dump(dict(data,updated=time.time()),f); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,ROOT/(name+'.json'))
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def rotation_time(config_path, state_path):
    try:
        fd = os.open(config_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as config:
            info = os.fstat(config.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022 or info.st_nlink != 1
                    or not 0 < info.st_size <= 65536):
                return None
            raw = config.read(65537)
            if len(raw) != info.st_size:
                return None
        path = json.loads(raw)["log"]
        if not isinstance(path, str) or not Path(path).is_absolute() or not path.isprintable():
            return None
        with state_path.open() as state:
            raw = state.read(65537)
        if len(raw) > 65536:
            return None
    except (OSError, ValueError, KeyError, TypeError):
        return None
    match = re.search(
        r'^"' + re.escape(path) + r'" (\d{4}-\d{1,2}-\d{1,2}-\d{1,2}:\d{1,2}:\d{1,2})$',
        raw, re.M,
    )
    return match[1] if match else None


def rotation():
    publish("logrotate", {
        "check_success": os.environ.get("SERVICE_RESULT") == "success",
        "rotation_host_time": rotation_time(TRAFFIC_CONFIG, ROTATION_STATE),
    })
if __name__=='__main__': rotation()
