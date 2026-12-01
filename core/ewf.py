"""E01 (Expert Witness Format) auto-mount helper.

TSK tools (mmls, fls, fsstat, icat) on Ubuntu are not compiled with libewf
support, so they cannot read .E01 files directly. This module transparently
mounts E01 files via ewfmount (FUSE) and returns the raw image path that
TSK tools CAN read.

Mounts are cached process-wide so repeated calls in the same investigation
don't re-mount. Cleanup is registered atexit so FUSE mounts are released
when the process exits normally.

Requires FUSE to be available in the container:
    devices: ["/dev/fuse"]
    cap_add: ["SYS_ADMIN"]
    security_opt: ["apparmor:unconfined"]
"""
from __future__ import annotations

import atexit
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

from mcp_server.guardrails import validate_evidence_path

# Extensions handled by ewfmount. Keep in sync with core/evidence.py disk map.
_EWF_EXTS = {".e01", ".ex01", ".l01", ".lx01", ".s01"}

# path (as given) -> raw image path inside the FUSE mount
_MOUNTS: dict[str, str] = {}


def is_ewf(path: str) -> bool:
    """Return True if the path has an EWF-family extension."""
    return Path(path).suffix.lower() in _EWF_EXTS


def _mount_dir(src: str) -> str:
    # Hash the absolute path so the same E01 mounted twice hits the same
    # directory and we don't accidentally double-mount.
    h = hashlib.sha1(os.path.abspath(src).encode()).hexdigest()[:12]
    return os.path.join(tempfile.gettempdir(), "sift-ewf", h)


def ensure_raw(path: str) -> str:
    """Resolve an E01 image to its raw (FUSE-exposed) path.

    If path is not an EWF image, returns it unchanged.
    If path is an EWF image:
      - ewfmount it (if not already mounted)
      - return the path to ewf1 inside the FUSE mount

    Raises RuntimeError if ewfmount fails — typically because FUSE isn't
    available in the container, which is an architectural prerequisite.
    Raises ValueError if the image is outside the evidence directories.

    ewfmount and fusermount are called directly rather than through
    guardrails.safe_exec() because mounting is synchronous setup, not an
    analysis step. The E01 path is still validated first.
    """
    if not is_ewf(path):
        return path
    validate_evidence_path(path)

    cached = _MOUNTS.get(path)
    if cached and os.path.exists(cached):
        return cached

    mnt = _mount_dir(path)
    os.makedirs(mnt, exist_ok=True)
    raw = os.path.join(mnt, "ewf1")

    # If something's already mounted there (reused dir from a prior run
    # in the same process), trust it.
    if os.path.exists(raw):
        _MOUNTS[path] = raw
        return raw

    proc = subprocess.run(
        ["ewfmount", path, mnt],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0 or not os.path.exists(raw):
        raise RuntimeError(
            f"ewfmount failed for {path}: "
            f"{proc.stderr.strip() or proc.stdout.strip() or 'unknown error'}"
        )

    _MOUNTS[path] = raw
    return raw


def cleanup_mounts() -> None:
    """Unmount all E01 FUSE mounts created by this process."""
    seen: set[str] = set()
    for raw in list(_MOUNTS.values()):
        mnt = os.path.dirname(raw)
        if mnt in seen:
            continue
        seen.add(mnt)
        try:
            subprocess.run(
                ["fusermount", "-u", mnt],
                capture_output=True,
                timeout=10,
            )
        except Exception:
            # Best-effort — if the mount is already gone or fusermount
            # is missing, there's nothing we can do at shutdown.
            pass
    _MOUNTS.clear()


atexit.register(cleanup_mounts)
