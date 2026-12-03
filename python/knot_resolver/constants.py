import sysconfig
from pathlib import Path

VERSION = "6.5.1"
USER = "knot-resolver"
GROUP = "knot-resolver"

# dirs paths
RUN_DIR = Path("/run/knot-resolver")
ETC_DIR = Path("/etc/knot-resolver")
CACHE_DIR = Path("/var/cache/knot-resolver")
SBIN_DIR = Path("/usr/sbin")
PYBIN_DIR = Path(sysconfig.get_path("scripts"))

# files paths
CONFIG_FILE = ETC_DIR / "config.yaml"
API_SOCK_FILE = RUN_DIR / "kres-api.sock"

# executables paths
DAEMON_EXECUTABLE = SBIN_DIR / "kresd"
CACHE_GC_EXECUTABLE = SBIN_DIR / "kres-cache-gc"
MANAGER_EXECUTABLE = PYBIN_DIR / "kres-manager"
