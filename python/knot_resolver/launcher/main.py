from __future__ import annotations

import asyncio
import sys

from knot_resolver.common.args import parse_args
from knot_resolver.common.logging import start_logging

from .launcher import start_resolver

LAUNCHER_DESCRIPTION = (
    "Knot Resolver - A modern, high-performance, modular DNS resolver "
    "with DNSSEC validation and advanced policy."
)


def main() -> None:
    args = parse_args(LAUNCHER_DESCRIPTION)
    start_logging("launcher", args, True)
    exit_code = asyncio.run(start_resolver(args))
    sys.exit(exit_code)
