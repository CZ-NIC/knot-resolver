from __future__ import annotations

import os
from pathlib import Path
from typing import Final

# Service account
KRES_USER: Final[str] = os.environ.get("KRES_USER", "knot-resolver")
KRES_GROUP: Final[str] = os.environ.get("KRES_GROUP", "knot-resolver")

# Runtime directories
KRES_RUNDIR_DEFAULT: Final[Path] = Path("/run/knot-resolver")
KRES_CACHE_STORAGE_DEFAULT: Final[Path] = Path("/var/cache/knot-resolver")

# Configuration and runtime files
KRES_CONFIG_FILE_DEFAULT: Final[Path] = Path("/etc/knot-resolver/config.yaml")
KRES_MANAGEMENT_UNIX_SOCKET_DEFAULT: Final[Path] = KRES_RUNDIR_DEFAULT / "kres-api.sock"
