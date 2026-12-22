"""Read-only file integrity monitoring with an authenticated baseline."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
import tempfile
from pathlib import Path

KEY_BYTES = 32
SCHEMA_VERSION = 1
MAX_MANIFEST = 32 * 1024 * 1024
CHUNK = 1024 * 1024


class IntegrityError(Exception):
    """The integrity check cannot safely produce a reliable result."""


def require_posix():
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise IntegrityError("Linux or macOS with POSIX descriptor support is required")


def outside_root(root: Path, path: Path):
    if path.resolve().is_relative_to(root.resolve()):
        raise IntegrityError(f"key and baseline must be outside monitored root: {path.name}")


def secure_create(path: Path, data: bytes):
    """Write an owner-only file atomically; never overwrite an existing path."""
    tmp_path = None
    try:
        fd, name = tempfile.mkstemp(prefix=".fim-", dir=path.parent)
        tmp_path = Path(name)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(tmp_path, path, follow_symlinks=False)
    finally:
        if tmp_path is not None:
            tmp_path.unlink()


def read_regular(path: Path, max_bytes: int, private: bool = False) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise IntegrityError(f"not a regular file: {path.name}")
        if private and info.st_mode & 0o077:
            raise IntegrityError("key must not be accessible by group or other users")
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise IntegrityError(f"{path.name}: exceeds supported size")
    return data


def load_key(path: Path) -> bytes:
    key = read_regular(path, KEY_BYTES, private=True)
    if len(key) != KEY_BYTES:
        raise IntegrityError("key must contain exactly 32 bytes")
    return key


def identity(info: os.stat_result):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_mode)


def file_record(dir_fd: int, name: str, expected: os.stat_result) -> dict:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=dir_fd), "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or identity(before) != identity(expected):
            raise IntegrityError(f"file changed or is not regular: {name}")
        digest = hashlib.sha256()
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
        after = os.fstat(handle.fileno())
        if identity(before) != identity(after):
            raise IntegrityError(f"file changed during scan: {name}")
    return {"sha256": digest.hexdigest(), "size": before.st_size,
            "mode": format(stat.S_IMODE(before.st_mode), "04o")}


def snapshot(root: Path) -> dict:
    """Use directory descriptors and refuse symlinks or special files."""
    require_posix()
    if root.is_symlink() or not root.is_dir():
        raise IntegrityError("root must be a real directory, not a symlink")
    root = root.absolute()
    records = {}

    def on_error(exc):
        raise exc

    for directory, dirs, names, dir_fd in os.fwalk(
        root, topdown=True, onerror=on_error, follow_symlinks=False
    ):
        dirs.sort()
        for name in dirs:
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode):
                raise IntegrityError(f"symlink or non-directory in scan: {name}")
        for name in sorted(names):
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise IntegrityError(f"symlink or special file in scan: {name}")
            relative = (Path(directory) / name).relative_to(root).as_posix()
            records[relative] = file_record(dir_fd, name, info)
    return {"version": SCHEMA_VERSION, "files": records}


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def authenticate(manifest: dict, key: bytes) -> dict:
    mac = hmac.new(key, canonical(manifest), hashlib.sha256).hexdigest()
    return {"manifest": manifest, "hmac_sha256": mac}


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise IntegrityError("duplicate JSON property")
        result[key] = value
    return result


def validate_manifest(manifest: dict):
    if not isinstance(manifest, dict) or set(manifest) != {"version", "files"}:
        raise IntegrityError("invalid manifest structure")
    if type(manifest["version"]) is not int or manifest["version"] != SCHEMA_VERSION:
        raise IntegrityError("unsupported manifest version")
    if not isinstance(manifest["files"], dict):
        raise IntegrityError("invalid file records")
    for path, record in manifest["files"].items():
        if not path or path.startswith("/") or any(p in {"", ".", ".."} for p in path.split("/")):
            raise IntegrityError("invalid relative path in manifest")
        if not isinstance(record, dict) or set(record) != {"sha256", "size", "mode"}:
            raise IntegrityError("invalid file record")
        if (not isinstance(record["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", record["sha256"])
                or type(record["size"]) is not int or record["size"] < 0
                or not isinstance(record["mode"], str)
                or not re.fullmatch(r"[0-7]{4}", record["mode"])):
            raise IntegrityError("invalid file attributes")


def read_baseline(path: Path, key: bytes) -> dict:
    try:
        data = json.loads(read_regular(path, MAX_MANIFEST),
                          object_pairs_hook=unique_pairs)
        if not isinstance(data, dict) or set(data) != {"manifest", "hmac_sha256"}:
            raise IntegrityError("invalid baseline envelope")
        manifest = data["manifest"]
        mac = data["hmac_sha256"]
        expected = authenticate(manifest, key)["hmac_sha256"]
        if not isinstance(mac, str) or not re.fullmatch(r"[0-9a-f]{64}", mac):
            raise IntegrityError("invalid baseline authentication tag")
        if not hmac.compare_digest(expected, mac):
            raise IntegrityError("baseline authentication failed")
        validate_manifest(manifest)
        return manifest
    except (ValueError, TypeError, RecursionError) as exc:
        raise IntegrityError("invalid baseline JSON") from exc


def compare(baseline: dict, current: dict) -> dict:
    old, new = baseline["files"], current["files"]
    added = sorted(new.keys() - old.keys())
    removed = sorted(old.keys() - new.keys())
    changed = [{"path": path,
                "attributes": [field for field in ("sha256", "size", "mode")
                               if old[path][field] != new[path][field]]}
               for path in sorted(old.keys() & new.keys()) if old[path] != new[path]]
    return {"status": "drift" if added or removed or changed else "clean",
            "added": added, "removed": removed, "changed": changed,
            "baseline_files": len(old), "current_files": len(new)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    keygen = subs.add_parser("init-key", help="create a new private 256-bit key")
    keygen.add_argument("--key", type=Path, required=True)
    for command in ("baseline", "audit"):
        sub = subs.add_parser(command)
        sub.add_argument("--root", type=Path, required=True)
        sub.add_argument("--key", type=Path, required=True)
        sub.add_argument("--baseline", type=Path, required=True)
    args = parser.parse_args()
    try:
        require_posix()
        if args.command == "init-key":
            secure_create(args.key, secrets.token_bytes(KEY_BYTES))
            return 0
        outside_root(args.root, args.key)
        outside_root(args.root, args.baseline)
        key = load_key(args.key)
        if args.command == "baseline":
            manifest = snapshot(args.root)
            envelope = canonical(authenticate(manifest, key)) + b"\n"
            if len(envelope) > MAX_MANIFEST:
                raise IntegrityError("baseline exceeds supported size")
            secure_create(args.baseline, envelope)
            print(json.dumps({"status": "baseline-created", "files": len(manifest["files"])}))
            return 0
        baseline = read_baseline(args.baseline, key)
        result = compare(baseline, snapshot(args.root))
        print(json.dumps(result, indent=2))
        return 1 if result["status"] == "drift" else 0
    except (OSError, IntegrityError, ValueError) as exc:
        print(json.dumps({"status": "error", "message": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
