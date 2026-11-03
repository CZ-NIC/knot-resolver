from __future__ import annotations

import fcntl
import os
import signal
from pwd import getpwuid
from typing import TYPE_CHECKING, Any

from knot_resolver import __version__
from knot_resolver.common.logging import get_logger, reconfigure_logging
from knot_resolver.constants import KRES_USER
from knot_resolver.controller import SupervisordController
from knot_resolver.controller.exceptions import ControllerError
from knot_resolver.datamodel.config_schema import KresConfig, get_rundir_without_validation
from knot_resolver.datamodel.globals import Context, set_global_validation_context
from knot_resolver.exceptions import KresError
from knot_resolver.manager.server import load_raw_config
from knot_resolver.platform import IS_LINUX
from knot_resolver.utils.modeling.parsing import data_combine

if TYPE_CHECKING:
    from pathlib import Path

    from knot_resolver.common.args import KresArgs


logger = get_logger(__name__)


if IS_LINUX:
    import ctypes
    import ctypes.util

    PR_SET_THP_DISABLE = 41
    PR_THP_DISABLE_EXCEPT_ADVISED = ctypes.c_ulong(2)

    def linux_disable_transparent_huge_pages() -> None:
        libc_path = ctypes.util.find_library("c")
        if libc_path is None:
            logger.warning("Unable to find libc; cannot disable THP (Transparent Huge Pages).")
            return

        libc = ctypes.CDLL(libc_path, use_errno=True)
        prctl = libc.prctl

        if (
            prctl(
                PR_SET_THP_DISABLE,
                ctypes.c_long(1),
                PR_THP_DISABLE_EXCEPT_ADVISED,
                ctypes.c_ulong(0),
                ctypes.c_ulong(0),
            )
            == 0
        ):
            logger.info("THP (Transparent Huge Pages) disabled except advised.")
            return
        errno = ctypes.get_errno()

        if (
            prctl(
                PR_SET_THP_DISABLE,
                ctypes.c_long(1),
                ctypes.c_ulong(0),
                ctypes.c_ulong(0),
                ctypes.c_ulong(0),
            )
            == 0
        ):
            logger.info("THP (Transparent Huge Pages) disabled.")
            return
        fallback_errno = ctypes.get_errno()

        logger.warning(
            "Unable to disable THP (Transparent Huge Pages) (errno=%d: %s; fallback errno=%d: %s).",
            errno,
            os.strerror(errno),
            fallback_errno,
            os.strerror(fallback_errno),
        )


async def start_resolver(args: KresArgs) -> int:
    logger.notice(f"Starting Knot Resolver {__version__}...")

    # TODO(amrazek): This should be just a temporary solution
    # for passing the log level from the launcher arguments.
    os.environ["KRES_LOGTARGET"] = args.logtarget

    # Block signals during initialization
    blocked_signals = {signal.SIGHUP, signal.SIGINT, signal.SIGTERM}
    signal.pthread_sigmask(signal.SIG_BLOCK, blocked_signals)

    warning_msg = (
        "This may affect configuration validation and the proper functioning of the resolver. Is this intentional?"
    )
    try:
        # Check that we are running under the intended user
        current_user = getpwuid(os.getuid()).pw_name
        if current_user != KRES_USER:
            logger.warning(
                "Knot Resolver does not run as the default '%s' user, but as '%s' instead. %s",
                KRES_USER,
                current_user,
                warning_msg,
            )
    except KeyError:
        logger.warning("Knot Resolver is running under an unknown user. %s", warning_msg)

    # Check that we are not running as root
    if os.geteuid() == 0:
        logger.warning("It is not recommended to run under root privileges unless there is no other option.")

    try:
        config_data: dict[str, Any] = {}
        for config_file in args.config:
            # warning about the different parent directories of each config file
            # compared to the first one which is used as the prefix path
            if args.config[0].parent != config_file.parent:
                logger.warning(
                    "The configuration file '%s' has a parent directory that is different"
                    " from '%s', which is used as the prefix for relative paths."
                    "This can cause issues with files that are configured with relative paths.",
                    config_file,
                    args.config[0],
                )

            # Preprocess config - load from file or in general take it to the last step before validation.
            config_raw = await load_raw_config(config_file)

            # combine data from all config files
            config_data = data_combine(config_data, config_raw)

        # before processing any configuration, set validation context
        #  - resolve_root: root against which all relative paths will be resolved
        #  - strict_validation: check for path existence during configuration validation
        #  - permissions_default: validate dirs/files rwx permissions against default user:group in constants
        set_global_validation_context(Context(args.config[0].parent, True, False))

        # Change current working directory
        rundir = get_rundir_without_validation(config_data).to_path()
        logger.debug("Changing working directory to '%s'.", rundir.absolute())
        os.chdir(rundir)

        # Validate configuration data
        config = KresConfig(config_data)

    except KresError as e:
        logger.error(e)
        return 1

    # Reconfigure logging based on config
    reconfigure_logging("launcher", config, True)

    if IS_LINUX:
        # Disable Transparent Huge Pages on Linux for this process and all children.
        # THP causes large memory footprint in kresd processes (peaks and not returning memory).
        linux_disable_transparent_huge_pages()

    # We don't want more than one Knot Resolver in a single working directory.
    lock_path: Path = rundir / ".lock"
    lock = lock_path.open("w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        logger.error("Rundir already in use: %s", rundir.absolute())
        return 1

    controller = SupervisordController(args, config)
    try:
        controller.write_config()

        # Unblock signals, this could actually terminate us straight away
        signal.pthread_sigmask(signal.SIG_UNBLOCK, blocked_signals)

        # Critical: make the lock FD survive exec()
        os.set_inheritable(lock.fileno(), True)

        controller.exec()
    except ControllerError as e:
        logger.critical(e)
        return 1
    except Exception:
        logger.exception("Uncaught generic exception during supervisord controller startup...")
        return 1
    return 0
