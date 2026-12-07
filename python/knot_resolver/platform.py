from __future__ import annotations

import platform
import re

SYSTEM = platform.system()
SYSTEM_RELEASE = platform.release()

IS_LINUX = SYSTEM == "Linux"
IS_FREEBSD = SYSTEM == "FreeBSD"


def _get_major_version() -> int | None:
    match = re.match(r"(\d+)", SYSTEM_RELEASE)
    return int(match.group(1)) if match else None


SYSTEM_MAJOR_VERSION = _get_major_version()
