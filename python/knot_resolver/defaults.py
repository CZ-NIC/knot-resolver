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
