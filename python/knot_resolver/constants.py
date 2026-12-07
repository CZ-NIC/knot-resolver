import sysconfig
from pathlib import Path

# Service account
KRES_USER = "knot-resolver"
KRES_GROUP = "knot-resolver"

# Default runtime directories
KRES_RUN_DIR_DEFAULT = Path("/run/knot-resolver")
KRES_ETC_DIR_DEFAULT = Path("/etc/knot-resolver")
KRES_CACHE_DIR_DEFAULT = Path("/var/cache/knot-resolver")

# Default configuration and runtime files
KRES_CONFIG_FILE_DEFAULT = KRES_ETC_DIR_DEFAULT / "config.yaml"
KRES_API_SOCKET_FILE_DEFAULT = KRES_RUN_DIR_DEFAULT / "kres-api.sock"

# Executable directories
_SBIN_DIR = Path("/usr/sbin")
_PYBIN_DIR = Path(sysconfig.get_path("scripts"))

# Executable paths
KRES_MANAGER_EXECUTABLE = _PYBIN_DIR / "kres-manager"
KRES_DAEMON_EXECUTABLE = _SBIN_DIR / "kresd"
KRES_CACHE_GC_EXECUTABLE = _SBIN_DIR / "kres-cache-gc"
KRES_CLIENT_EXECUTABLE = _PYBIN_DIR / "kresctl"
