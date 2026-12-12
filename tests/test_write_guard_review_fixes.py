"""Regressions for the review of the write-layer guard placement.

1. A move landing a .md whose source isn't readable text shows the guards a Path, not None.
2. A move whose link preview errored is refused when guards are registered.
3. A dry run keys rewrite warnings by the walk's path, as ``diffs`` is keyed. Not
   reachable today (the walk doesn't follow symlinked folders); pinned so it stays so.
4. A guard's prebuilt WriteRejected doesn't collect warnings across writes.
5. parse_frontmatter reads CR and CRLF line endings as the index does.
"""

import json

import pytest

from obsidian_vault_mcp import config, links, write_events, write_guards
from obsidian_vault_mcp.frontmatter_index import parse_frontmatter
from obsidian_vault_mcp.tools.manage import vault_move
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


# --- 1. unreadable moved note ---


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


# --- 2. preview error ---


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


# --- 3. warnings keyed by walk path ---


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


# --- 4. prebuilt refusal ---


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


# --- 5. line endings ---


@pytest.mark.parametrize("eol", ["\r", "\r\n", "\n"])
def test_parse_frontmatter_line_endings(eol):
    text = eol.join(["---", "status: active", "---", "", "body", ""])
    assert parse_frontmatter(text) == {"status": "active"}


# --- 6. before-state of a rewrite that moves with the move ---


def _not_worse(intent):
    """Stateless: a write may not make readable frontmatter unreadable."""
    if not isinstance(intent.content, str):
        return None
    before = config.VAULT_PATH / (intent.source or intent.path)
    was_ok = not before.is_file() or parse_frontmatter(before.read_text(encoding="utf-8")) is not None
    if was_ok and parse_frontmatter(intent.content) is None:
        raise WriteRejected("frontmatter would become unreadable")
    return None


def test_folder_move_with_a_broken_note_linking_into_the_folder(vault_dir):
    proj = vault_dir / "proj"
    proj.mkdir()
    (proj / "target.md").write_text("target\n")
    (proj / "bad.md").write_text("---\nkey: [unclosed\n---\nsee [[proj/target]]\n")
    seen = []
    register_write_guard(lambda i: seen.append(i) or None)
    register_write_guard(_not_worse)

    result = json.loads(vault_move("proj", "archive/proj"))

    assert result["moved"] is True, result
    assert "[[archive/proj/target]]" in (vault_dir / "archive/proj/bad.md").read_text()
    rewrite = next(i for i in seen if i.operation == "updated")
    assert (rewrite.path, rewrite.source) == ("archive/proj/bad.md", "proj/bad.md")
    assert len([i for i in seen if i.operation == "updated"]) == 1  # not consulted again after the move


def test_a_rewrite_that_stays_put_has_no_source(vault_dir):
    (vault_dir / "linker.md").write_text("see [[test-note]]\n")
    seen = []
    register_write_guard(lambda i: seen.append(i) or None)
    json.loads(vault_move("test-note.md", "renamed.md"))
    rewrite = next(i for i in seen if i.operation == "updated")
    assert (rewrite.path, rewrite.source) == ("linker.md", None)
