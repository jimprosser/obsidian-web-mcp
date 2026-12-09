"""Core filesystem operations for the Obsidian vault."""

import ctypes
import errno
import fnmatch
import os
import shutil
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import config
from .content_extractors import apply_content_extractors
from .write_guards import CreateRaced, _guard_write, _has_write_guards


def _publish_mode(target: Path, tmp_fd: int) -> None:
    """Give the about-to-be-published temp file the mode a normal write would produce.

    tempfile.mkstemp() always creates its file 0600 (a temp-file security default),
    ignoring the process umask; that mode would otherwise survive the os.replace and
    silently downgrade every file the server writes -- breaking sync daemons / other
    readers and clobbering an existing note's permissions on each edit.

    Overwriting an existing file: keep that file's current mode (a write must not change
    permissions). New file: reproduce open()'s default, 0666 & ~umask. We fchmod the fd,
    not the path, so this can't be raced onto a symlinked target between here and replace.
    A no-op on platforms without fchmod (Windows), where mode bits are meaningless.
    """
    if not hasattr(os, "fchmod"):
        return
    try:
        mode = stat.S_IMODE(os.stat(target).st_mode)
    except FileNotFoundError:
        umask = os.umask(0)
        os.umask(umask)
        mode = 0o666 & ~umask
    os.fchmod(tmp_fd, mode)


def resolve_vault_path(relative_path: str) -> Path:
    """Resolve a relative path against the vault root, with safety checks.

    Raises ValueError if the path escapes the vault, contains null bytes,
    or touches dotfile/dot-directory components.
    """
    if "\x00" in relative_path:
        raise ValueError("Path contains null bytes")

    # Check for dot-prefixed components (blocks .obsidian, .trash, dotfiles)
    parts = Path(relative_path).parts
    for part in parts:
        if part.startswith("."):
            raise ValueError(
                f"Path component '{part}' starts with '.'; dotfiles and hidden directories are not allowed"
            )

    resolved = (config.VAULT_PATH / relative_path).resolve()
    vault_root = config.VAULT_PATH.resolve()

    if not str(resolved).startswith(str(vault_root) + os.sep) and resolved != vault_root:
        raise ValueError("Path resolves outside the vault root")

    return resolved


def resolve_vault_read_path(relative_path: str) -> Path:
    """Resolve a readable vault path; even legitimate in-vault hardlinks are unsupported.

    Raise ValueError on a security refusal, never a benign empty-read sentinel.
    """
    path = resolve_vault_path(relative_path)
    if not path.is_file():
        raise FileNotFoundError(f"Not a file: {relative_path}")
    if path.stat().st_nlink > 1:
        raise ValueError(f"Refusing hardlinked file: {relative_path}")
    return path


def _iso_timestamp(ts: float) -> str:
    """Convert a Unix timestamp to an ISO 8601 string in UTC."""
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


class BinaryFileTypeError(UnicodeDecodeError):
    """A file whose extension is on the binary allowlist, refused as text (#95).

    A UnicodeDecodeError on purpose: every caller already handles one as "not a text file",
    so a binary type is refused exactly the way an undecodable file is, whatever its bytes.
    """

    def __init__(self, relative_path: str, suffix: str):
        super().__init__("utf-8", b"", 0, 0, "binary file type")
        self.relative_path = relative_path
        self.suffix = suffix

    def __str__(self) -> str:
        return f"{self.relative_path} is a binary file ({self.suffix}), not text"


def binary_extensions() -> frozenset[str]:
    """Extensions decided as binary by name, never by content: those on the binary allowlist.

    A PDF whose bytes happen to be all ASCII decodes as UTF-8; judged by its bytes it was
    read as text and editable as text, which breaks its stream lengths and xref offsets.
    The binary write path already trusts the declared extension; reads and text writes
    follow the same rule. That includes the types an operator adds through
    VAULT_EXTRA_BINARY_MEDIA_TYPES_JSON: a .docx the binary write path accepts is binary
    here too, so a text write cannot replace it.
    """
    # Imported here: tools.write imports this module.
    from .tools.write import allowed_binary_media_types

    return frozenset(ext for extensions in allowed_binary_media_types().values() for ext in extensions)


def read_file(relative_path: str, *, extract: bool = False) -> tuple[str, dict]:
    """Read a file and return (content, metadata).

    Metadata keys: size (int), modified (ISO str), created (ISO str).

    extract: offer a file that is not valid UTF-8 to the registered content extractors
    (``content_extractors``). Only the read tools pass True. Every other caller reads in
    order to write back, and extracted text written back would replace the binary.
    """
    path = resolve_vault_read_path(relative_path)

    stat = path.stat()
    from_extractor = False
    try:
        suffix = path.suffix.lower()
        if suffix in binary_extensions():
            raise BinaryFileTypeError(relative_path, suffix)
        content = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        extracted = apply_content_extractors(relative_path, path) if extract else None
        if extracted is None:
            raise
        content = extracted
        from_extractor = True

    metadata = {
        "size": stat.st_size,
        "modified": _iso_timestamp(stat.st_mtime),
        "created": _iso_timestamp(stat.st_birthtime if hasattr(stat, "st_birthtime") else stat.st_ctime),
    }
    if from_extractor:
        # Say so in the response: the content is not what the file holds. Without this a
        # model that gets the safe decode error from vault_edit can fall back to
        # vault_write and replace the file with the extracted text. Only set when an
        # extractor supplied the content, so an ordinary read is unchanged.
        metadata["extracted"] = True

    return content, metadata


def write_file_atomic(
    relative_path: str, content: str, create_dirs: bool = True, overwrite: bool = True
) -> tuple[bool, int]:
    """Write content to a file atomically.

    Returns (is_new_file, bytes_written). Writes to a tempfile in the same
    directory then puts it in place, so readers never see a partial write.
    With overwrite=False an existing file is never replaced, not even by a
    concurrent writer: see _place_atomic.

    Consults the write guards first (``write_guards``); a refusal raises WriteRejected
    and nothing is written.
    """
    suffix = Path(relative_path).suffix.lower()
    if suffix in binary_extensions():
        # Text writes never create or replace a binary type, whatever the content: a PDF
        # replaced by its extracted text is gone (#95). Binary writes go through
        # write_bytes_atomic, which does not pass here.
        raise ValueError(
            f"{relative_path} is a binary file type ({suffix}); a text write cannot create or "
            "replace it. Use vault_write_binary or a signed upload."
        )
    encoded = content.encode("utf-8")
    if len(encoded) > config.MAX_CONTENT_SIZE:
        raise ValueError(
            f"Content size {len(encoded)} bytes exceeds limit of {config.MAX_CONTENT_SIZE} bytes"
        )
    is_new = _place_atomic(relative_path, lambda f: f.write(encoded), create_dirs, overwrite, content)
    return is_new, len(encoded)


def write_bytes_atomic(
    relative_path: str, content: bytes, create_dirs: bool = True, overwrite: bool = True
) -> tuple[bool, int]:
    """Write raw bytes to a file atomically.

    The binary counterpart of write_file_atomic: writes to a tempfile in the same
    directory then puts it in place, so readers never see a partial write.
    Returns (is_new_file, bytes_written).

    With overwrite=False the placement is a true no-clobber: it uses os.link, which fails
    atomically if the target already exists, closing the check-then-write race that a plain
    exists()-then-os.replace would leave open. With overwrite=True it os.replace()s.
    """
    if len(content) > config.MAX_BINARY_SIZE:
        raise ValueError(
            f"Content size {len(content)} bytes exceeds limit of {config.MAX_BINARY_SIZE} bytes"
        )
    is_new = _place_atomic(relative_path, lambda f: f.write(content), create_dirs, overwrite, content)
    return is_new, len(content)


def write_file_from_path_atomic(
    relative_path: str, source: Path, create_dirs: bool = True, overwrite: bool = True
) -> tuple[bool, int]:
    """Copy a file (e.g. a streamed upload in the staging dir) into the vault atomically.

    Same placement guarantees as write_bytes_atomic, without holding the content in
    memory. The source may sit on another filesystem, so it is copied into a temp file
    next to the target rather than renamed. The size limit is the caller's: the upload
    route enforces its own cap while streaming. The write guards get the source's Path,
    not its bytes.
    """
    size = source.stat().st_size

    def fill(f):
        with open(source, "rb") as src:
            shutil.copyfileobj(src, f, 1024 * 1024)

    is_new = _place_atomic(relative_path, fill, create_dirs, overwrite, source)
    return is_new, size


def _renameat2_noreplace():
    """libc renameat2 with RENAME_NOREPLACE where available (Linux, glibc 2.28+), else None."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fn = libc.renameat2
    except (OSError, AttributeError):
        return None
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    return fn


_RENAMEAT2 = _renameat2_noreplace()
_AT_FDCWD = -100
_RENAME_NOREPLACE = 1


def _rename_noreplace(src: str, dst: Path) -> bool:
    """Rename src to dst only if dst does not exist, atomically. False if unsupported here.

    Raises FileExistsError when dst exists. Unlike os.link, the new file never has a
    second link, so the read paths' hardlink refusal can't catch it mid-placement.
    """
    if _RENAMEAT2 is None:
        return False
    if _RENAMEAT2(_AT_FDCWD, os.fsencode(src), _AT_FDCWD, os.fsencode(dst), _RENAME_NOREPLACE) == 0:
        return True
    err = ctypes.get_errno()
    if err == errno.EEXIST:
        raise FileExistsError(err, os.strerror(err), str(dst))
    if err in (errno.EINVAL, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP):
        return False  # this filesystem or kernel lacks RENAME_NOREPLACE
    raise OSError(err, os.strerror(err), str(dst))


def _create_noclobber(tmp_path: str, path: Path) -> None:
    """Put tmp_path at path only if path does not exist; FileExistsError if it does.

    In order of preference: renameat2(RENAME_NOREPLACE); os.link, then drop the temp
    name; and on a filesystem without hardlinks (SMB, exFAT, some FUSE mounts), claim
    the name with O_EXCL and replace that empty placeholder, removing the placeholder if
    the replace fails so a failed create never leaves an empty note behind.
    """
    if _rename_noreplace(tmp_path, path):
        return
    try:
        os.link(tmp_path, path)
        return
    except FileExistsError:
        raise
    except OSError:
        pass  # any other refusal means no usable hardlinks here, not that path exists
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        placeholder = os.fstat(fd)
    finally:
        os.close(fd)
    try:
        os.replace(tmp_path, path)
    except BaseException:
        try:
            now = path.stat()
            if (now.st_dev, now.st_ino) == (placeholder.st_dev, placeholder.st_ino):
                os.unlink(path)
        except OSError:
            pass
        raise


def _place_atomic(relative_path: str, fill, create_dirs: bool, overwrite: bool, content) -> bool:
    """Consult the write guards, then fill a temp file next to the target and replace or
    no-clobber place it.

    ``content`` is what the guards are shown (see ``write_guards.WriteIntent``). A create
    they approved is placed create-only; losing that to another writer raises CreateRaced.
    """
    path = resolve_vault_path(relative_path)
    requested_overwrite = overwrite
    overwrite = _guard_write(relative_path, content, overwrite=overwrite)
    is_new = not path.exists()

    if create_dirs:
        path.parent.mkdir(parents=True, exist_ok=True)

    # Write to a temp file in the same directory, then put it in place atomically.
    fd, tmp_path = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            fill(f)
            _publish_mode(path, f.fileno())
        if overwrite:
            os.replace(tmp_path, path)
        else:
            try:
                _create_noclobber(tmp_path, path)
            except FileExistsError:
                if requested_overwrite:
                    raise CreateRaced(relative_path) from None
                raise FileExistsError(f"File already exists: {relative_path}")
            is_new = True
    finally:
        # Gone already when renamed into place; left behind by os.link or a failure.
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

    return is_new


def check_move(source: str, destination: str, create_dirs: bool = True) -> tuple[Path, Path]:
    """Validate a move without making it, so a dry run refuses what the move would.

    Covers the move's own rules. A filesystem refusal (permissions, a file where a
    parent directory should be) still surfaces only when the move runs.
    Returns the resolved (source, destination).
    """
    src = resolve_vault_path(source)
    dst = resolve_vault_path(destination)

    if not src.exists():
        raise FileNotFoundError(f"Source does not exist: {source}")

    if dst.exists():
        raise FileExistsError(f"Destination already exists: {destination}")

    if src.is_dir() and src in dst.parents:
        raise ValueError(f"Cannot move a directory into itself: {source} -> {destination}")

    if not create_dirs and not dst.parent.is_dir():
        raise FileNotFoundError(f"Destination directory does not exist: {Path(destination).parent}")

    return src, dst


def moved_content(source: str, destination: str) -> str | Path | None:
    """What a move carries, for the write guards, when either end is a .md file; else None.

    Judged by both ends: renaming notes.txt to notes.md lands a note as surely as a write
    does. The source's text when it reads as a note; otherwise, for a file (a binary, bad
    UTF-8, a hardlink the read path refuses), its absolute ``Path``, so a guard can't
    mistake an unreadable note for a directory move and wave it through. Read without
    content extractors, so a binary's extracted text never stands in.
    """
    if not (source.lower().endswith(".md") or destination.lower().endswith(".md")):
        return None
    src = resolve_vault_path(source)
    if not src.is_file():
        return None
    try:
        content, _ = read_file(source)
        return content
    except (OSError, ValueError, UnicodeDecodeError):
        return src


def move_path(
    source: str, destination: str, create_dirs: bool = True
) -> bool:
    """Move a file or directory from source to destination.

    Both paths are relative to the vault root. Raises if the destination
    already exists. Consults the write guards after validating the move.
    """
    src, dst = check_move(source, destination, create_dirs)
    if _has_write_guards():  # spares the source read when nothing is guarding
        _guard_write(destination, moved_content(source, destination), operation="moved", source=source)

    if create_dirs:
        dst.parent.mkdir(parents=True, exist_ok=True)

    shutil.move(str(src), str(dst))
    return True


def delete_path(relative_path: str) -> bool:
    """Soft-delete by moving the path into .trash/ at the vault root.

    Refuses to delete non-empty directories.
    """
    path = resolve_vault_path(relative_path)

    if not path.exists():
        raise FileNotFoundError(f"Path does not exist: {relative_path}")

    if path.is_dir() and any(path.iterdir()):
        raise ValueError(f"Refusing to delete non-empty directory: {relative_path}")

    _guard_write(relative_path, operation="deleted")

    trash_dir = config.VAULT_PATH.resolve() / ".trash"
    trash_dir.mkdir(exist_ok=True)

    dest = trash_dir / path.name

    # Avoid collisions in .trash by appending a timestamp
    if dest.exists():
        ts = datetime.now(tz=timezone.utc).strftime("%Y%m%d%H%M%S")
        dest = trash_dir / f"{path.stem}_{ts}{path.suffix}"

    shutil.move(str(path), str(dest))
    return True


def list_directory(
    relative_path: str,
    depth: int = 1,
    include_files: bool = True,
    include_dirs: bool = True,
    pattern: str | None = None,
) -> list[dict]:
    """List directory contents recursively up to *depth* levels.

    Returns a list of dicts with keys: name, path (relative to vault),
    type ("file" or "dir"), size, modified.
    """
    depth = min(depth, config.MAX_LIST_DEPTH)

    root = resolve_vault_path(relative_path)
    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {relative_path}")

    vault_root = config.VAULT_PATH.resolve()
    results: list[dict] = []

    def _walk(dir_path: Path, current_depth: int) -> None:
        if current_depth > depth:
            return

        try:
            entries = sorted(dir_path.iterdir(), key=lambda p: p.name.lower())
        except PermissionError as exc:
            # An unreadable directory is not an empty directory. Propagate the
            # failure so remote clients can distinguish a TCC/permission issue
            # from a genuinely empty vault. Name the directory relative to the
            # vault, like the sibling errors do: the absolute path would hand the
            # client the server's filesystem layout (and, on iCloud, the account).
            rel = dir_path.relative_to(vault_root)
            where = "the vault root" if str(rel) == "." else str(rel)
            raise PermissionError(f"Permission denied listing directory: {where}") from exc

        for entry in entries:
            # Skip excluded directories at every level
            if entry.name in config.EXCLUDED_DIRS:
                continue

            is_dir = entry.is_dir()

            if is_dir and not include_dirs:
                # Still recurse even if we're not listing dirs
                _walk(entry, current_depth + 1)
                continue

            if not is_dir and not include_files:
                continue

            # Apply glob pattern filter
            if pattern and not fnmatch.fnmatch(entry.name, pattern):
                if is_dir:
                    _walk(entry, current_depth + 1)
                continue

            try:
                stat = entry.stat()
            except OSError:
                continue

            rel = str(entry.relative_to(vault_root))

            results.append({
                "name": entry.name,
                "path": rel,
                "type": "dir" if is_dir else "file",
                "size": stat.st_size,
                "modified": _iso_timestamp(stat.st_mtime),
            })

            if is_dir:
                _walk(entry, current_depth + 1)

    _walk(root, 1)
    return results
