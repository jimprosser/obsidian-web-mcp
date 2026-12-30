"""Write guards run in the shared write layer, so no write path can skip them.

What is pinned here, per the review on #124:

1. Every mutating MCP tool, called the way a client calls it, consults the guards: a
   refuse-everything guard leaves the vault byte-identical whichever tool runs, and a tool
   added later without an entry in the table below fails the test.
2. A write that never touches a tool (an extension, a timer) is guarded too.
3. When a guard runs nothing has changed on disk: the old content is at ``path``, and a
   create's path is absent.
4. With a content extractor registered, a guard on a binary write sees the bytes or the
   staged path, never extracted text.
5. ``parse_frontmatter`` agrees with the index, including where ruamel would not.
6. Abuse: a raising guard, an async guard, a non-list return and a symlinked path.
"""

import asyncio
import base64
import datetime
import hashlib
import json
import os
import shutil
from pathlib import Path

import pytest

from obsidian_vault_mcp import config, content_extractors, server, write_events, write_guards
from obsidian_vault_mcp.frontmatter_index import FrontmatterIndex, parse_frontmatter
from obsidian_vault_mcp.vault import (
    delete_path,
    move_path,
    write_bytes_atomic,
    write_file_atomic,
    write_file_from_path_atomic,
)
from obsidian_vault_mcp.write_guards import WriteIntent, WriteRejected, register_write_guard

from .test_content_extractors import call_tool
from .test_signed_upload import client, local_path, request_url

PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256))
PDF = b"%PDF-1.4\n\xff\xfe\x00\x01 scanned page bytes\n%%EOF\n"
EXTRACTED = "OCR text that must never be written"


@pytest.fixture(autouse=True)
def clean_registries():
    write_guards._write_guards.clear()
    write_events._write_listeners.clear()
    content_extractors._content_extractors.clear()
    yield
    write_guards._write_guards.clear()
    write_events._write_listeners.clear()
    content_extractors._content_extractors.clear()


@pytest.fixture
def upload_env(vault_dir, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "UPLOAD_STAGING_DIR", tmp_path / "uploads")
    monkeypatch.setattr(config, "VAULT_UPLOAD_URL_SECRET", "upload-secret")
    monkeypatch.setattr(config, "VAULT_AUDIT_LOG_PATH", str(tmp_path / "audit" / "audit.jsonl"))


def upload(path: str, body: bytes = PNG) -> tuple[int, dict]:
    """Request a signed upload URL through the tool and POST to it through build_app."""
    grant = request_url(path=path, max_size_bytes=len(body))
    response = client().post(local_path(grant["upload_url"]), content=body, headers={"Content-Type": "image/png"})
    return response.status_code, response.json()


def snapshot(root: Path) -> dict:
    """Every file under the vault (the trash included) and its digest."""
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def mutating_tools() -> set[str]:
    return {
        t.name for t in asyncio.run(server.mcp.list_tools())
        if not (t.annotations and t.annotations.readOnlyHint)
    }


NODE = {"type": "text", "text": "t", "x": 0, "y": 0, "width": 1, "height": 1}

# One call per mutating tool that would change the vault if no guard stopped it.
MUTATIONS = {
    "vault_write": [
        {"path": "new.md", "content": "x"},
        {"path": "test-note.md", "content": "x"},
        {"path": "test-note.md", "content": "---\nextra: 1\n---\n", "merge_frontmatter": True},
    ],
    "vault_write_binary": [
        {"path": "img/a.png", "data": base64.b64encode(PNG).decode(), "media_type": "image/png"},
        {"path": "seed.png", "data": base64.b64encode(PNG).decode(), "media_type": "image/png", "overwrite": True},
    ],
    "vault_edit": [{"path": "test-note.md", "edits": [{"old_text": "test note", "new_text": "edited"}]}],
    "vault_append": [{"path": "test-note.md", "content": "more"}, {"path": "fresh.md", "content": "more"}],
    "vault_batch_frontmatter_update": [{"updates": [{"path": "test-note.md", "fields": {"a": 1}}]}],
    "vault_move": [
        {"source": "test-note.md", "destination": "moved/test-note.md"},
        {"source": "subfolder", "destination": "elsewhere"},
    ],
    "vault_delete": [{"path": "no-frontmatter.md", "confirm": True}],
    "vault_canvas_add_node": [{"path": "board.canvas", "node": NODE}, {"path": "new.canvas", "node": NODE}],
    "vault_canvas_add_edge": [{"path": "board.canvas", "edge": {"fromNode": "n1", "toNode": "n1", "fromSide": "right", "toSide": "left"}}],
    "vault_daily_note_append": [{"content": "logged"}],
    # Writes only a grant to the staging dir; the vault write is the upload it signs.
    "vault_request_upload_url": "upload",
}


def test_every_mutating_tool_consults_the_guards(vault_dir, upload_env):
    """No mutating tool can change the vault past a guard that refuses everything."""
    assert set(MUTATIONS) == mutating_tools(), (
        "a mutating tool was added or removed: give it an entry in MUTATIONS"
    )
    (vault_dir / "linker.md").write_text("See [[test-note]].\n", encoding="utf-8")
    (vault_dir / "seed.png").write_bytes(b"old")
    (vault_dir / "board.canvas").write_text(
        json.dumps({"nodes": [{"id": "n1", **NODE}], "edges": []}), encoding="utf-8"
    )
    before = snapshot(vault_dir)

    consulted = []

    def refuse(intent):
        consulted.append(intent.operation)
        raise WriteRejected("everything is refused")

    register_write_guard(refuse)
    events = []
    write_events.register_write_listener(lambda op, paths: events.append(op))

    for name, calls in MUTATIONS.items():
        if calls == "upload":
            status, body = upload("scan.png")
            assert status == 403 and body["rejected"] is True, (name, body)
            continue
        for arguments in calls:
            consulted.clear()
            result = call_tool(name, arguments)
            assert consulted, f"{name}({arguments}) never consulted the guards: {result}"
            assert "rejected" in json.dumps(result), (name, arguments, result)

    assert snapshot(vault_dir) == before
    assert events == []


def test_without_guards_the_same_calls_change_the_vault(vault_dir, upload_env):
    """The control for the test above: each call really writes when nothing refuses it."""
    (vault_dir / "linker.md").write_text("See [[test-note]].\n", encoding="utf-8")
    (vault_dir / "seed.png").write_bytes(b"old")
    (vault_dir / "board.canvas").write_text(
        json.dumps({"nodes": [{"id": "n1", **NODE}], "edges": []}), encoding="utf-8"
    )
    pristine = vault_dir.parent / "pristine"
    shutil.copytree(vault_dir, pristine, symlinks=True)
    for name, calls in MUTATIONS.items():
        if calls == "upload":
            status, body = upload("scan.png")
            assert status == 201, body
            continue
        for arguments in calls:
            # Each call starts from the same vault the guarded test saw.
            shutil.rmtree(vault_dir)
            shutil.copytree(pristine, vault_dir, symlinks=True)
            before = snapshot(vault_dir)
            result = call_tool(name, arguments)
            assert "error" not in json.dumps(result), (name, arguments, result)
            assert snapshot(vault_dir) != before, (name, arguments)


# --- 2. writes that never touch a tool -------------------------------------------------------

def _refuse(intent):
    raise WriteRejected({"reason": "no", "op": intent.operation})


def test_an_extension_write_through_the_vault_layer_is_guarded(vault_dir, tmp_path):
    register_write_guard(_refuse)
    staged = tmp_path / "staged.png"
    staged.write_bytes(PNG)
    before = snapshot(vault_dir)

    attempts = {
        "text": lambda: write_file_atomic("timer.md", "x"),
        "bytes": lambda: write_bytes_atomic("timer.png", PNG),
        "path": lambda: write_file_from_path_atomic("timer2.png", staged),
        "move": lambda: move_path("test-note.md", "timer-moved.md"),
        "delete": lambda: delete_path("test-note.md"),
    }
    for label, attempt in attempts.items():
        with pytest.raises(WriteRejected):
            attempt()
    assert snapshot(vault_dir) == before


def test_an_extension_write_gets_warnings_only_when_collected(vault_dir):
    register_write_guard(lambda i: ["noted"])
    assert write_file_atomic("plain.md", "x") == (True, 1)  # no collector: dropped, not raised
    with write_guards._collect_warnings() as warnings:
        write_file_atomic("plain.md", "y")
    assert warnings == ["noted"]


# --- 3. the before-state a guard sees ---------------------------------------------------------

def test_a_guard_sees_the_old_content_at_path_and_no_file_for_a_create(vault_dir):
    seen = []

    def look(intent):
        target = vault_dir / intent.path
        seen.append((intent.operation, target.read_text() if target.exists() else None, intent.content))

    register_write_guard(look)
    old = (vault_dir / "test-note.md").read_text()
    call_tool("vault_edit", {"path": "test-note.md", "edits": [{"old_text": "test note", "new_text": "edited"}]})
    call_tool("vault_write", {"path": "brand-new.md", "content": "hello"})

    assert seen[0] == ("updated", old, old.replace("test note", "edited"))
    assert seen[1] == ("created", None, "hello")


def test_a_move_guard_sees_the_source_in_place_and_no_destination(vault_dir):
    seen = []

    def look(intent):
        seen.append(((vault_dir / intent.source).exists(), (vault_dir / intent.path).exists()))

    register_write_guard(look)
    call_tool("vault_move", {"source": "test-note.md", "destination": "moved.md"})
    assert seen == [(True, False)]


def test_a_delete_guard_sees_the_file_still_there(vault_dir):
    seen = []
    register_write_guard(lambda i: seen.append((vault_dir / i.path).read_text()))
    original = (vault_dir / "no-frontmatter.md").read_text()
    call_tool("vault_delete", {"path": "no-frontmatter.md", "confirm": True})
    assert seen == [original]


# --- 4. binary writes, with a content extractor registered -------------------------------------

@pytest.fixture
def extractor(vault_dir):
    (vault_dir / "scan.pdf").write_bytes(PDF)
    content_extractors.register_content_extractor(lambda *args: EXTRACTED)
    # Precondition: the extractor really produces text, so the checks below can't pass vacuously.
    assert call_tool("vault_read", {"path": "scan.pdf"})["content"] == EXTRACTED


def test_with_an_extractor_binary_writes_show_the_guard_bytes_or_a_path(vault_dir, upload_env, extractor):
    seen = []

    def record(intent):
        # A staged upload is removed after the commit: read it while the guard runs.
        content = intent.content
        if isinstance(content, Path):
            assert not content.is_relative_to(vault_dir)
            content = ("staged", content.read_bytes())
        seen.append((intent.operation, intent.path, content))

    register_write_guard(record)

    call_tool("vault_write_binary", {
        "path": "scan.pdf", "data": base64.b64encode(PDF + b"v2").decode(),
        "media_type": "application/pdf", "overwrite": True,
    })
    status, _ = upload("photo.png")
    call_tool("vault_move", {"source": "scan.pdf", "destination": "archive/scan.pdf"})

    assert status == 201
    write, staged, move = seen
    assert write == ("updated", "scan.pdf", PDF + b"v2")
    assert staged == ("created", "photo.png", ("staged", PNG))
    assert move == ("moved", "archive/scan.pdf", None)
    assert all(EXTRACTED not in repr(content) for _, _, content in seen)


def test_with_an_extractor_text_writes_to_a_binary_never_reach_a_guard(vault_dir, extractor):
    seen = []
    register_write_guard(lambda i: seen.append(i))
    for name, arguments in [
        ("vault_write", {"path": "scan.pdf", "content": EXTRACTED}),
        ("vault_edit", {"path": "scan.pdf", "edits": [{"old_text": "OCR", "new_text": "x"}]}),
        ("vault_append", {"path": "scan.pdf", "content": "more"}),
        ("vault_batch_frontmatter_update", {"updates": [{"path": "scan.pdf", "fields": {"a": 1}}]}),
    ]:
        assert "error" in json.dumps(call_tool(name, arguments)), name
    assert seen == []
    assert (vault_dir / "scan.pdf").read_bytes() == PDF


# --- 5. parse_frontmatter agrees with the index ------------------------------------------------

@pytest.mark.parametrize("text", [
    "---\nstatus: active\ndue: 2026-12-09\n---\nbody\n",
    "no frontmatter at all\n",
    "---\nstatus: [unclosed\n---\nbody\n",
    "---\n---\nempty block\n",
    "---\r\ntitle: crlf\r\n---\r\nbody\r\n",
    "---\nkey: value\n",  # never closed
])
def test_parse_frontmatter_matches_what_the_index_holds(vault_dir, text):
    (vault_dir / "probe.md").write_bytes(text.encode("utf-8"))
    index = FrontmatterIndex()
    assert parse_frontmatter(text) == index._parse_frontmatter(vault_dir / "probe.md")


def test_parse_frontmatter_returns_the_index_types_and_none_for_what_it_drops():
    assert parse_frontmatter("---\ndue: 2026-12-09\n---\n") == {"due": datetime.date(2026, 12, 9)}
    assert parse_frontmatter("plain\n") == {}
    assert parse_frontmatter("---\nstatus: [unclosed\n---\n") is None


# --- 6. abuse ------------------------------------------------------------------------------------

def test_a_raising_guard_refuses_at_the_write_layer(vault_dir):
    def boom(intent):
        raise RuntimeError(f"secret content {intent.content!r}")

    register_write_guard(boom)
    with pytest.raises(WriteRejected) as excinfo:
        write_file_atomic("x.md", "private words")
    assert excinfo.value.payload == {"reason": "write guard failed: RuntimeError"}
    assert "private words" not in str(excinfo.value.response("x.md"))
    assert not (vault_dir / "x.md").exists()


def test_an_async_guard_is_refused_and_writes_go_on_unguarded_by_it(vault_dir):
    async def guard(intent):
        raise WriteRejected("never awaited")

    class Callable:
        async def __call__(self, intent):
            raise WriteRejected("never awaited")

    for candidate in (guard, Callable()):
        with pytest.raises(TypeError):
            register_write_guard(candidate)
    assert write_guards._write_guards == []


@pytest.mark.parametrize("returned", [True, False, "warning", ("a",), {"w": 1}, ["ok", 3], 0])
def test_a_non_list_return_refuses_at_the_write_layer(vault_dir, returned):
    register_write_guard(lambda i: returned)
    resp = call_tool("vault_write", {"path": "x.md", "content": "x"})
    assert resp["rejected"] is True and "returned" in resp["reason"]
    assert not (vault_dir / "x.md").exists()


def test_a_symlinked_path_reaches_the_guard_canonical_at_every_entry(vault_dir, tmp_path):
    (vault_dir / "Protected").mkdir()
    (vault_dir / "Protected" / "secret.md").write_text("secret\n")
    os.symlink(vault_dir / "Protected", vault_dir / "alias")

    def protect(intent):
        for p in (intent.path, intent.source):
            if p is not None and (p == "Protected" or p.startswith("Protected/")):
                raise WriteRejected("protected")

    register_write_guard(protect)
    with pytest.raises(WriteRejected):
        write_file_atomic("alias/secret.md", "pwned")
    with pytest.raises(WriteRejected):
        write_bytes_atomic("alias/x.png", PNG)
    with pytest.raises(WriteRejected):
        move_path("alias/secret.md", "out.md")
    with pytest.raises(WriteRejected):
        delete_path("alias/secret.md")
    assert call_tool("vault_append", {"path": "alias/secret.md", "content": "x"})["rejected"] is True
    assert (vault_dir / "Protected" / "secret.md").read_text() == "secret\n"
    assert not (vault_dir / "out.md").exists()


def test_preapproval_cannot_leak_past_the_move_that_made_it(vault_dir):
    """An intent approved for a move's rewrite is not a pass for a later, identical write."""
    consulted = []
    register_write_guard(lambda i: consulted.append(i.path))
    intent = WriteIntent("updated", "test-note.md", "x")
    with write_guards._preapproved({intent: []}):
        write_file_atomic("test-note.md", "x")
    write_file_atomic("test-note.md", "x")
    assert consulted == ["test-note.md"]
