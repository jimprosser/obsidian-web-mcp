"""Create-only placement (overwrite=False): atomic, no clobber, and nothing left behind.

1. renameat2(RENAME_NOREPLACE), where available, places the file without a second link.
2. Any renameat2 failure but EEXIST falls through to os.link (a seccomp EPERM, say).
3. Any os.link failure but EEXIST falls through to the O_EXCL placeholder.
4. A failed placeholder replace removes the placeholder: no empty note is left.
5. Every route still refuses an existing file and leaves no temp file.
"""

import ctypes
import errno
import os
import sys

import pytest

from obsidian_vault_mcp import vault
from obsidian_vault_mcp.vault import write_file_atomic

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="renameat2 is Linux-only")


def _fail(err):
    def fn(*args, **kwargs):
        raise OSError(err, os.strerror(err))
    return fn


def _no_link_used(*args, **kwargs):
    raise AssertionError("os.link used")


@pytest.fixture
def no_renameat2(monkeypatch):
    monkeypatch.setattr(vault, "_RENAMEAT2", None)


@pytest.fixture
def no_hardlinks(monkeypatch, no_renameat2):
    monkeypatch.setattr(vault.os, "link", _fail(errno.ENOTSUP))


def _tmp_files(vault_dir):
    return list(vault_dir.rglob("*.tmp"))


@linux_only
def test_renameat2_places_without_a_second_link(vault_dir, monkeypatch):
    assert vault._RENAMEAT2 is not None
    monkeypatch.setattr(vault.os, "link", _no_link_used)
    write_file_atomic("new.md", "hello\n", overwrite=False)
    assert (vault_dir / "new.md").read_text() == "hello\n"
    assert (vault_dir / "new.md").stat().st_nlink == 1
    assert not _tmp_files(vault_dir)


@linux_only
@pytest.mark.parametrize("err", [errno.EPERM, errno.EACCES, errno.EINVAL, errno.ENOSYS])
def test_a_renameat2_failure_falls_through_to_link(vault_dir, monkeypatch, err):
    def refusing(*args):
        ctypes.set_errno(err)
        return -1

    monkeypatch.setattr(vault, "_RENAMEAT2", refusing)
    write_file_atomic("new.md", "hello\n", overwrite=False)
    assert (vault_dir / "new.md").read_text() == "hello\n"
    assert not _tmp_files(vault_dir)


@pytest.mark.parametrize("err", [errno.EPERM, errno.ENOTSUP, errno.EINVAL, errno.EACCES, errno.EIO])
def test_any_link_refusal_falls_through_to_the_placeholder(vault_dir, monkeypatch, no_renameat2, err):
    monkeypatch.setattr(vault.os, "link", _fail(err))
    write_file_atomic("new.md", "hello\n", overwrite=False)
    assert (vault_dir / "new.md").read_text() == "hello\n"
    assert not _tmp_files(vault_dir)


def test_a_failed_placeholder_replace_leaves_no_empty_note(vault_dir, monkeypatch, no_hardlinks):
    monkeypatch.setattr(vault.os, "replace", _fail(errno.EIO))
    with pytest.raises(OSError):
        write_file_atomic("new.md", "hello\n", overwrite=False)
    assert not (vault_dir / "new.md").exists()
    assert not _tmp_files(vault_dir)


@pytest.mark.parametrize("route", ["renameat2", "link", "placeholder"])
def test_every_route_refuses_an_existing_file(vault_dir, monkeypatch, route):
    if route == "renameat2" and vault._RENAMEAT2 is None:
        pytest.skip("renameat2 unavailable")
    if route != "renameat2":
        monkeypatch.setattr(vault, "_RENAMEAT2", None)
    if route == "placeholder":
        monkeypatch.setattr(vault.os, "link", _fail(errno.ENOTSUP))
    before = (vault_dir / "test-note.md").read_bytes()
    with pytest.raises(FileExistsError, match="already exists"):
        write_file_atomic("test-note.md", "clobber\n", overwrite=False)
    assert (vault_dir / "test-note.md").read_bytes() == before
    assert not _tmp_files(vault_dir)
