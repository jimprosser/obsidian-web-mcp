"""Regressions for the review of the write-layer guard placement.

1. A no-clobber create never leaves an empty placeholder, and falls back on any link
   refusal, not a fixed list of errnos.
2. Where renameat2 is available, a create never gives the new note a second link.
3. A move landing a .md whose source isn't readable text shows the guards a Path, not None.
4. A move whose link preview errored is refused when guards are registered.
5. A dry run keys rewrite warnings by the walk's path, as ``diffs`` is keyed. Not
   reachable today (the walk doesn't follow symlinked folders); pinned so it stays so.
6. A guard's prebuilt WriteRejected doesn't collect warnings across writes.
7. parse_frontmatter reads CR and CRLF line endings as the index does.
"""

import errno
import json
import os
import sys
from pathlib import Path

import pytest

from obsidian_vault_mcp import links, vault, write_events, write_guards
from obsidian_vault_mcp.frontmatter_index import parse_frontmatter
from obsidian_vault_mcp.tools.manage import vault_move
from obsidian_vault_mcp.vault import write_file_atomic
from obsidian_vault_mcp.write_guards import WriteRejected, register_write_guard, run_write_guards, WriteIntent


@pytest.fixture(autouse=True)
def clean_registries():
    write_guards._write_guards.clear()
    write_events._write_listeners.clear()
    yield
    write_guards._write_guards.clear()
    write_events._write_listeners.clear()


def _approve(intent):
    return None


@pytest.fixture
def no_renameat2(monkeypatch):
    monkeypatch.setattr(vault, "_RENAMEAT2", None, raising=False)


def _refuse_link(err):
    def link(src, dst):
        raise OSError(err, os.strerror(err))
    return link


# --- 1. fallback create ---


@pytest.mark.parametrize("err", [errno.EINVAL, errno.EACCES, errno.EIO, errno.ENOTSUP])
def test_create_falls_back_on_any_link_refusal(vault_dir, monkeypatch, no_renameat2, err):
    register_write_guard(_approve)
    monkeypatch.setattr(vault.os, "link", _refuse_link(err))
    write_file_atomic("new.md", "hello\n")
    assert (vault_dir / "new.md").read_text() == "hello\n"
    assert not list(vault_dir.glob("*.tmp"))


def test_failed_fallback_leaves_no_empty_note(vault_dir, monkeypatch, no_renameat2):
    register_write_guard(_approve)
    monkeypatch.setattr(vault.os, "link", _refuse_link(errno.ENOTSUP))

    def replace(src, dst):
        raise OSError(errno.EIO, "boom")

    monkeypatch.setattr(vault.os, "replace", replace)
    with pytest.raises(OSError):
        write_file_atomic("new.md", "hello\n")
    assert not (vault_dir / "new.md").exists()
    assert not list(vault_dir.glob("*.tmp"))


def test_fallback_create_still_refuses_an_existing_file(vault_dir, monkeypatch, no_renameat2):
    monkeypatch.setattr(vault.os, "link", _refuse_link(errno.ENOTSUP))
    with pytest.raises(FileExistsError):
        write_file_atomic("test-note.md", "clobber\n", overwrite=False)
    assert "clobber" not in (vault_dir / "test-note.md").read_text()


# --- 2. no second link ---


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="renameat2 is Linux-only")
def test_create_never_hardlinks_the_new_note(vault_dir, monkeypatch):
    register_write_guard(_approve)

    def link(src, dst):
        raise AssertionError("os.link used though renameat2 is available")

    monkeypatch.setattr(vault.os, "link", link)
    write_file_atomic("new.md", "hello\n")
    assert (vault_dir / "new.md").stat().st_nlink == 1
    with pytest.raises(FileExistsError):
        write_file_atomic("new.md", "again\n", overwrite=False)


# --- 3. unreadable moved note ---


def test_binary_renamed_to_md_shows_guards_a_path(vault_dir):
    (vault_dir / "scan.pdf").write_bytes(b"%PDF-1.4\n\xff\xfe\x00 binary\n")
    seen = []
    register_write_guard(lambda i: seen.append(i.content))
    result = json.loads(vault_move("scan.pdf", "scan.md"))
    assert result["moved"] is True
    assert seen == [vault_dir.resolve() / "scan.pdf"]


def test_directory_move_still_shows_none(vault_dir):
    seen = []
    register_write_guard(lambda i: seen.append(i.content))
    json.loads(vault_move("subfolder", "moved.md"))
    assert seen[0] is None


# --- 4. preview error ---


def test_move_refused_when_link_preview_errors(vault_dir, monkeypatch):
    register_write_guard(_approve)

    def broken():
        raise RuntimeError("walk failed")
        yield

    monkeypatch.setattr(links, "_iter_markdown_files", broken)
    result = json.loads(vault_move("test-note.md", "renamed.md"))
    assert result["moved"] is False and result["rejected"] is True
    assert "walk failed" in result["error"]
    assert (vault_dir / "test-note.md").exists()


# --- 5. warnings keyed by walk path ---


def test_dry_run_warnings_keyed_like_diffs(vault_dir):
    real = vault_dir / "Real" / "Notes"
    real.mkdir(parents=True)
    (real / "a.md").write_text("see [[test-note]]\n")
    (vault_dir / "Notes").symlink_to(real, target_is_directory=True)
    register_write_guard(lambda i: ["w"] if i.operation == "updated" else None)
    result = json.loads(vault_move("test-note.md", "renamed.md", dry_run=True))
    preview = result["links"]
    assert set(preview["warnings"]) <= set(preview["diffs"])
    assert preview["warnings"]


# --- 6. prebuilt refusal ---


def test_prebuilt_refusal_does_not_accumulate_warnings(vault_dir):
    READ_ONLY = WriteRejected("read-only")
    register_write_guard(lambda i: ["w1"] if i.path == "a.md" else None)

    def refuse(i):
        raise READ_ONLY

    register_write_guard(refuse)
    with pytest.raises(WriteRejected) as first:
        run_write_guards(WriteIntent("created", "a.md", "x"))
    assert first.value.warnings == ["w1"]
    with pytest.raises(WriteRejected) as second:
        run_write_guards(WriteIntent("created", "b.md", "x"))
    assert second.value.warnings == []
    assert READ_ONLY.warnings == []


# --- 7. line endings ---


@pytest.mark.parametrize("eol", ["\r", "\r\n", "\n"])
def test_parse_frontmatter_line_endings(eol):
    text = eol.join(["---", "status: active", "---", "", "body", ""])
    assert parse_frontmatter(text) == {"status": "active"}
