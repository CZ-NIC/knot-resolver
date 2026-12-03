from __future__ import annotations

import importlib.util

from .platform import IS_FREEBSD, IS_LINUX, SYSTEM_MAJOR_VERSION

HAS_WATCHDOG = bool(importlib.util.find_spec("watchdog"))
HAS_PROMETHEUS = bool(importlib.util.find_spec("prometheus_client"))

# It is possible to configure multiple kresd workers on Linux systems due to the SO_REUSEPORT socket option.
# FreeBSD version >=12 supports it specifically due to the additional SO_REUSEPORT_LB socket option.
SUPPORTS_WORKERS = IS_LINUX or (
    IS_FREEBSD
    and SYSTEM_MAJOR_VERSION is not None
    and SYSTEM_MAJOR_VERSION >= 12
)

# Systemd-like NOTIFY message is supported only on Linux systems
SUPPORTS_NOTIFY = IS_LINUX
