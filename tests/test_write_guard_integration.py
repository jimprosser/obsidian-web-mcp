"""The core mutation tools consult write guards BEFORE touching disk.

Semantics under test: a guard sees a WriteIntent (operation, canonical path, resulting
content, and the source of a move); a refusal
returns the tool's error shape with the guard's payload merged in and leaves the file
untouched; a refused write fires no write event; a batch reports the refusal per file
and still writes the others; a move passes the destination path and the source text;
an approval's warnings reach the response, and only when there are any; core writes the
content it computed, never anything a guard did to the intent; dry runs consult the guards
and write nothing; vault_edit does not consult guards on a no-change edit; with no guards
registered every tool behaves exactly as before.
"""

import base64
import json
import os

import pytest

from obsidian_vault_mcp import write_events, write_guards
from obsidian_vault_mcp.write_guards import WriteRejected
from obsidian_vault_mcp.tools.canvas import vault_canvas_add_edge, vault_canvas_add_node
from obsidian_vault_mcp.tools.daily import vault_daily_note_append
from obsidian_vault_mcp.tools.manage import vault_delete, vault_move
from obsidian_vault_mcp.tools.write import (
    vault_append,
    vault_batch_frontmatter_update,
    vault_edit,
    vault_write,
    vault_write_binary,
)

PNG_1X1 = base64.b64encode(
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
).decode()


@pytest.fixture(autouse=True)
def clean_registries():
    """No guard or listener outlives its test, whatever the test does."""
    write_guards._write_guards.clear()
    write_events._write_listeners.clear()
    yield
    write_guards._write_guards.clear()
    write_events._write_listeners.clear()


@pytest.fixture
def seen():
    """Record every (operation, path, content) a guard is consulted with; isolate the registry."""
    write_guards._write_guards.clear()
    calls = []
    write_guards.register_write_guard(lambda i: calls.append((i.operation, i.path, i.content)))
    yield calls
    write_guards._write_guards.clear()


@pytest.fixture
def refuse_all():
    """A guard that refuses everything with a recognisable payload; plus a write-event capture."""
    write_guards._write_guards.clear()
    write_events._write_listeners.clear()

    def guard(intent):
        raise WriteRejected({"errors": [{"code": "E_TEST", "op": intent.operation}], "mode": "block"})

    write_guards.register_write_guard(guard)
    events = []
    write_events.register_write_listener(lambda op, paths: events.append((op, paths)))
    yield events
    write_guards._write_guards.clear()
    write_events._write_listeners.clear()


# --- what a guard sees ---

def test_vault_write_new_file_is_created_with_content(vault_dir, seen):
    vault_write("fresh.md", "hello")
    assert seen == [("created", "fresh.md", "hello")]


def test_vault_write_existing_file_is_updated(vault_dir, seen):
    vault_write("test-note.md", "changed")
    assert seen == [("updated", "test-note.md", "changed")]


def test_vault_write_merge_frontmatter_passes_merged_content(vault_dir, seen):
    vault_write("test-note.md", "---\nextra: 1\n---\n\nnew body\n", merge_frontmatter=True)
    op, path, content = seen[0]
    assert (op, path) == ("updated", "test-note.md")
    assert "extra: 1" in content and "status: active" in content and "new body" in content
    assert content == (vault_dir / "test-note.md").read_text()


def test_vault_edit_passes_resulting_content(vault_dir, seen):
    vault_edit("test-note.md", [{"old_text": "test note", "new_text": "edited note"}])
    op, path, content = seen[0]
    assert (op, path) == ("updated", "test-note.md")
    assert "edited note" in content and "test note" not in content


def test_vault_edit_no_change_does_not_consult_guards(vault_dir, seen):
    vault_edit("test-note.md", [{"old_text": "test note", "new_text": "test note"}])
    vault_edit("test-note.md", [{"old_text": "test note", "new_text": "x"}, {"old_text": "nowhere", "new_text": "y"}], dry_run=True)
    assert seen == []


def test_vault_edit_dry_run_consults_guards_with_the_previewed_content(vault_dir, seen):
    before = (vault_dir / "test-note.md").read_text()
    vault_edit("test-note.md", [{"old_text": "test note", "new_text": "x"}], dry_run=True)
    assert seen == [("updated", "test-note.md", before.replace("test note", "x"))]
    assert (vault_dir / "test-note.md").read_text() == before


def test_refused_vault_edit_dry_run_reports_what_the_apply_would(vault_dir, refuse_all):
    before = (vault_dir / "test-note.md").read_text()
    resp = json.loads(vault_edit("test-note.md", [{"old_text": "test note", "new_text": "x"}], dry_run=True))
    _assert_rejected(resp, "updated")
    assert resp["dry_run"] is True and resp["changed"] is False
    assert (vault_dir / "test-note.md").read_text() == before
    assert refuse_all == []


def test_vault_append_passes_full_new_content(vault_dir, seen):
    vault_append("test-note.md", "tail", separator="\n")
    op, path, content = seen[0]
    assert (op, path) == ("updated", "test-note.md")
    assert content.endswith("\ntail")
    vault_append("brand-new.md", "first")
    assert seen[1] == ("created", "brand-new.md", "first")


def test_vault_batch_consults_per_file(vault_dir, seen):
    vault_batch_frontmatter_update([
        {"path": "test-note.md", "fields": {"status": "done"}},
        {"path": "subfolder/nested-note.md", "fields": {"status": "done"}},
    ])
    assert [(op, path) for op, path, _ in seen] == [
        ("updated", "test-note.md"),
        ("updated", "subfolder/nested-note.md"),
    ]
    assert all("status: done" in content for _, _, content in seen)


def test_vault_move_passes_destination_and_source_text(vault_dir, seen):
    vault_move("test-note.md", "moved/test-note.md")
    op, path, content = seen[0]
    assert (op, path) == ("moved", "moved/test-note.md")
    assert "This is a test note" in content


def test_vault_move_of_non_markdown_passes_none(vault_dir, seen):
    (vault_dir / "pic.png").write_bytes(b"\x89PNG")
    vault_move("pic.png", "img/pic.png")
    assert seen == [("moved", "img/pic.png", None)]


def test_vault_write_binary_passes_bytes(vault_dir, seen):
    vault_write_binary("img/a.png", PNG_1X1, "image/png")
    op, path, content = seen[0]
    assert (op, path) == ("created", "img/a.png")
    assert isinstance(content, bytes) and content.startswith(b"\x89PNG")


def test_canvas_tools_pass_serialised_canvas(vault_dir, seen):
    vault_canvas_add_node("board.canvas", {"type": "text", "text": "hi", "x": 0, "y": 0, "width": 10, "height": 10})
    assert seen[0][:2] == ("created", "board.canvas")
    assert json.loads(seen[0][2])["nodes"][0]["text"] == "hi"
    node_id = json.loads(seen[0][2])["nodes"][0]["id"]
    vault_canvas_add_edge("board.canvas", {"fromNode": node_id, "toNode": node_id})
    assert seen[1][:2] == ("updated", "board.canvas")
    assert len(json.loads(seen[1][2])["edges"]) == 1


def test_daily_note_append_goes_through_vault_append(vault_dir, seen):
    vault_daily_note_append("today's note")
    assert len(seen) == 1 and seen[0][0] == "created" and "today's note" in seen[0][2]


# --- a refusal ---

def _assert_rejected(resp, op):
    assert resp["error"] == "write rejected by guard"
    assert resp["rejected"] is True
    assert resp["mode"] == "block"
    assert resp["errors"] == [{"code": "E_TEST", "op": op}]


def test_refused_vault_write_does_not_touch_disk_or_fire(vault_dir, refuse_all):
    before = (vault_dir / "test-note.md").read_text()
    resp = json.loads(vault_write("test-note.md", "changed"))
    _assert_rejected(resp, "updated")
    assert resp["created"] is False
    assert (vault_dir / "test-note.md").read_text() == before

    resp = json.loads(vault_write("new.md", "x"))
    _assert_rejected(resp, "created")
    assert not (vault_dir / "new.md").exists()
    assert refuse_all == []


def test_refused_vault_edit_keeps_edit_shape(vault_dir, refuse_all):
    resp = json.loads(vault_edit("test-note.md", [{"old_text": "test note", "new_text": "x"}]))
    _assert_rejected(resp, "updated")
    assert resp["changed"] is False and resp["dry_run"] is False and resp["edits_applied"] == 0
    assert "test note" in (vault_dir / "test-note.md").read_text()


def test_refused_vault_append_keeps_append_shape(vault_dir, refuse_all):
    resp = json.loads(vault_append("test-note.md", "tail"))
    _assert_rejected(resp, "updated")
    assert resp["changed"] is False and resp["appended"] is False
    assert "tail" not in (vault_dir / "test-note.md").read_text()


def test_refused_batch_reports_per_file(vault_dir, refuse_all):
    resp = json.loads(vault_batch_frontmatter_update([{"path": "test-note.md", "fields": {"a": 1}}]))
    item = resp["results"][0]
    _assert_rejected(item, "updated")
    assert item["updated"] is False and item["path"] == "test-note.md"
    assert "a: 1" not in (vault_dir / "test-note.md").read_text()
    assert refuse_all == []


def test_batch_refusal_of_one_file_still_writes_the_others(vault_dir):
    write_guards._write_guards.clear()

    def guard(intent):
        if intent.path == "test-note.md":
            raise WriteRejected("not this one")

    write_guards.register_write_guard(guard)
    try:
        resp = json.loads(vault_batch_frontmatter_update([
            {"path": "test-note.md", "fields": {"a": 1}},
            {"path": "subfolder/nested-note.md", "fields": {"a": 1}},
        ]))
    finally:
        write_guards._write_guards.clear()

    first, second = resp["results"]
    assert first["updated"] is False and first["reason"] == "not this one"
    assert second["updated"] is True
    assert "a: 1" in (vault_dir / "subfolder/nested-note.md").read_text()


def test_refused_vault_move_leaves_source_in_place(vault_dir, refuse_all):
    resp = json.loads(vault_move("test-note.md", "elsewhere/test-note.md"))
    _assert_rejected(resp, "moved")
    assert resp["moved"] is False and resp["source"] == "test-note.md"
    assert (vault_dir / "test-note.md").exists()
    assert not (vault_dir / "elsewhere/test-note.md").exists()
    assert refuse_all == []


def test_refused_binary_write_and_canvas(vault_dir, refuse_all):
    resp = json.loads(vault_write_binary("img/a.png", PNG_1X1, "image/png"))
    _assert_rejected(resp, "created")
    assert resp["media_type"] == "image/png"
    assert not (vault_dir / "img/a.png").exists()

    resp = json.loads(vault_canvas_add_node("b.canvas", {"type": "text", "text": "hi", "x": 0, "y": 0, "width": 1, "height": 1}))
    _assert_rejected(resp, "created")
    assert not (vault_dir / "b.canvas").exists()


def test_crashing_guard_refuses_the_write(vault_dir):
    write_guards._write_guards.clear()
    write_guards.register_write_guard(lambda i: 1 / 0)
    try:
        resp = json.loads(vault_write("new.md", "x"))
    finally:
        write_guards._write_guards.clear()

    assert resp["rejected"] is True
    assert resp["reason"] == "write guard failed: ZeroDivisionError"
    assert not (vault_dir / "new.md").exists()


# --- stock server ---

def test_no_guards_is_byte_identical(vault_dir):
    write_guards._write_guards.clear()
    resp = json.loads(vault_write("new.md", "x"))
    assert resp == {"path": "new.md", "created": True, "size": 1}


def test_vault_move_dry_run_consults_guards_and_moves_nothing(vault_dir, seen):
    (vault_dir / "linker.md").write_text("See [[test-note]].\n", encoding="utf-8")
    resp = json.loads(vault_move("test-note.md", "moved/renamed.md", dry_run=True))
    assert [(op, path) for op, path, _ in seen] == [("moved", "moved/renamed.md"), ("updated", "linker.md")]
    assert seen[1][2] == "See [[renamed]].\n"
    assert resp["dry_run"] is True and resp["moved"] is False
    assert (vault_dir / "test-note.md").exists() and not (vault_dir / "moved").exists()
    assert (vault_dir / "linker.md").read_text(encoding="utf-8") == "See [[test-note]].\n"


def test_move_link_rewrite_consults_guards_per_file(vault_dir, seen):
    (vault_dir / "linker.md").write_text("See [[test-note]].\n", encoding="utf-8")
    vault_move("test-note.md", "moved/renamed.md")
    assert ("updated", "linker.md", "See [[renamed]].\n") in seen


@pytest.fixture
def refuse_linker():
    """A guard refusing any write to linker.md; plus a write-event capture."""
    write_guards._write_guards.clear()
    write_events._write_listeners.clear()
    calls = []

    def guard(intent):
        calls.append((intent.operation, intent.path))
        if intent.path == "linker.md":
            raise WriteRejected({"reason": "protected"})
        return ["looked"]

    write_guards.register_write_guard(guard)
    events = []
    write_events.register_write_listener(lambda op, paths: events.append((op, paths)))
    yield calls, events
    write_guards._write_guards.clear()
    write_events._write_listeners.clear()


def test_a_refused_link_rewrite_refuses_the_whole_move(vault_dir, refuse_linker):
    """Option (b): half a rename, links left on the old path, is worse than none."""
    calls, events = refuse_linker
    (vault_dir / "linker.md").write_text("See [[test-note]].\n", encoding="utf-8")
    (vault_dir / "other.md").write_text("Also [[test-note]].\n", encoding="utf-8")
    resp = json.loads(vault_move("test-note.md", "moved/renamed.md"))

    assert resp["moved"] is False and resp["rejected"] is True
    assert resp["path"] == "moved/renamed.md" and "nothing was moved" in resp["error"]
    assert resp["links"]["refused"] == [{"error": "protected", "path": "linker.md", "rejected": True, "reason": "protected"}]
    assert resp["warnings"] == ["looked"]  # the move's own approval
    assert (vault_dir / "test-note.md").exists() and not (vault_dir / "moved").exists()
    assert (vault_dir / "linker.md").read_text(encoding="utf-8") == "See [[test-note]].\n"
    assert (vault_dir / "other.md").read_text(encoding="utf-8") == "Also [[test-note]].\n"
    assert events == []


def test_a_refused_link_rewrite_refuses_the_dry_run_too(vault_dir, refuse_linker):
    (vault_dir / "linker.md").write_text("See [[test-note]].\n", encoding="utf-8")
    resp = json.loads(vault_move("test-note.md", "moved/renamed.md", dry_run=True))
    assert resp["rejected"] is True and resp["dry_run"] is True and resp["moved"] is False
    assert [r["path"] for r in resp["links"]["refused"]] == ["linker.md"]


def test_a_move_puts_each_rewrite_to_the_guards_once(vault_dir, seen):
    (vault_dir / "linker.md").write_text("See [[test-note]].\n", encoding="utf-8")
    resp = json.loads(vault_move("test-note.md", "moved/renamed.md"))
    assert resp["moved"] is True and resp["links"]["files"] == ["linker.md"]
    assert [(op, path) for op, path, _ in seen] == [("moved", "moved/renamed.md"), ("updated", "linker.md")]
    assert (vault_dir / "linker.md").read_text(encoding="utf-8") == "See [[renamed]].\n"


def test_a_rewrite_that_changed_since_the_check_is_put_to_the_guards_again(vault_dir):
    """The pre-approval covers the exact write approved; a file edited in between is asked afresh."""
    write_guards._write_guards.clear()
    linker = vault_dir / "linker.md"
    linker.write_text("See [[test-note]].\n", encoding="utf-8")
    calls = []

    def guard(intent):
        calls.append((intent.operation, intent.path, intent.content))
        if intent.path != "linker.md":
            return None
        if len([c for c in calls if c[1] == "linker.md"]) == 1:
            # Another writer edits the file between the check and the move (test-only side effect).
            linker.write_text("Edited. See [[test-note]].\n", encoding="utf-8")
            return None
        raise WriteRejected("changed since the check")

    write_guards.register_write_guard(guard)
    try:
        resp = json.loads(vault_move("test-note.md", "moved/renamed.md"))
    finally:
        write_guards._write_guards.clear()

    assert resp["moved"] is True
    assert [c[2] for c in calls if c[1] == "linker.md"] == ["See [[renamed]].\n", "Edited. See [[renamed]].\n"]
    assert [f["path"] for f in resp["links"]["failed"]] == ["linker.md"]
    assert linker.read_text(encoding="utf-8") == "Edited. See [[test-note]].\n"


def test_a_rewrite_of_a_file_moving_with_the_move_names_its_new_path(vault_dir, seen):
    (vault_dir / "Folder").mkdir()
    (vault_dir / "Folder" / "a.md").write_text("See [[b]].\n", encoding="utf-8")
    (vault_dir / "Folder" / "b.md").write_text("b\n", encoding="utf-8")
    (vault_dir / "outside.md").write_text("See [[Folder/b]].\n", encoding="utf-8")
    resp = json.loads(vault_move("Folder", "Renamed"))
    assert resp["moved"] is True
    assert ("updated", "outside.md", "See [[Renamed/b]].\n") in seen
    assert seen[0][:2] == ("moved", "Renamed")


def test_vault_delete_passes_path_and_none(vault_dir, seen):
    vault_delete("test-note.md", confirm=True)
    assert seen == [("deleted", "test-note.md", None)]


def test_unconfirmed_vault_delete_does_not_consult_guards(vault_dir, seen):
    vault_delete("test-note.md")
    assert seen == []


def test_refused_vault_delete_leaves_file_in_place(vault_dir, refuse_all):
    resp = json.loads(vault_delete("test-note.md", confirm=True))
    _assert_rejected(resp, "deleted")
    assert resp["deleted"] is False and resp["path"] == "test-note.md"
    assert (vault_dir / "test-note.md").exists()
    assert refuse_all == []


def test_vault_delete_refuses_a_bad_path_before_any_guard(vault_dir, seen):
    resp = json.loads(vault_delete("../outside.md", confirm=True))
    assert "error" in resp and "rejected" not in resp
    assert seen == []


# --- canonical paths and the move source ---

@pytest.fixture
def protect():
    """A path guard over Protected/: refuses any write landing there or moving out of it."""
    write_guards._write_guards.clear()

    def touches(path):
        # A directory move names the directory itself, so compare whole components.
        return path is not None and (path == "Protected" or path.startswith("Protected/"))

    def guard(intent):
        if touches(intent.path) or touches(intent.source):
            raise WriteRejected("protected")

    write_guards.register_write_guard(guard)
    yield
    write_guards._write_guards.clear()


@pytest.fixture
def protected_note(vault_dir):
    (vault_dir / "Protected").mkdir()
    note = vault_dir / "Protected" / "secret.md"
    note.write_text("secret\n")
    return note


def test_vault_move_passes_the_canonical_source(vault_dir, seen):
    vault_move("test-note.md", "moved/test-note.md")
    assert seen  # the guard ran
    write_guards._write_guards.clear()
    intents = []
    write_guards.register_write_guard(intents.append)
    vault_move("moved/test-note.md", "back.md")
    assert intents[0].source == "moved/test-note.md" and intents[0].path == "back.md"


def test_a_symlink_alias_cannot_slip_past_a_path_guard(vault_dir, protected_note, protect):
    os.symlink(vault_dir / "Protected", vault_dir / "alias")
    resp = json.loads(vault_write("alias/secret.md", "pwned"))
    assert resp["rejected"] is True
    assert protected_note.read_text() == "secret\n"


def test_moving_out_of_a_protected_folder_is_refused(vault_dir, protected_note, protect):
    resp = json.loads(vault_move("Protected/secret.md", "Public/stolen.md"))
    assert resp["rejected"] is True and resp["moved"] is False
    assert protected_note.exists() and not (vault_dir / "Public/stolen.md").exists()


def test_moving_a_protected_folder_is_refused(vault_dir, protected_note, protect):
    resp = json.loads(vault_move("Protected", "Elsewhere"))
    assert resp["rejected"] is True
    assert protected_note.exists()


# --- writes the tool refuses anyway never reach a guard ---

def test_create_only_write_over_an_existing_file_is_guarded_as_a_create(vault_dir, seen):
    """It can only ever create, and the file may be gone by the time it is placed."""
    resp = json.loads(vault_write("test-note.md", "x", overwrite=False))
    assert "already exists" in resp["error"] and "rejected" not in resp
    assert seen == [("created", "test-note.md", "x")]


def test_create_only_write_is_refused_by_a_guard_even_over_an_existing_file(vault_dir, refuse_all):
    before = (vault_dir / "test-note.md").read_bytes()
    resp = json.loads(vault_write("test-note.md", "x", overwrite=False))
    assert resp["rejected"] is True
    assert (vault_dir / "test-note.md").read_bytes() == before


def test_create_only_write_to_a_file_deleted_after_the_check_is_still_guarded(vault_dir, monkeypatch):
    """The gap: the file exists when the write is checked and is gone when it is placed."""
    from obsidian_vault_mcp import vault as vault_mod

    write_guards._write_guards.clear()
    calls = []
    write_guards.register_write_guard(lambda i: calls.append(i.operation))
    real_mkstemp = vault_mod.tempfile.mkstemp

    def mkstemp_after_delete(*args, **kwargs):
        (vault_dir / "test-note.md").unlink(missing_ok=True)  # another writer deletes it
        return real_mkstemp(*args, **kwargs)

    monkeypatch.setattr(vault_mod.tempfile, "mkstemp", mkstemp_after_delete)
    resp = json.loads(vault_write("test-note.md", "x", overwrite=False))
    write_guards._write_guards.clear()
    assert resp.get("created") is True
    assert calls == ["created"]


def test_deleting_a_missing_file_skips_the_guards(vault_dir, seen):
    resp = json.loads(vault_delete("missing.md", confirm=True))
    assert "error" in resp and "rejected" not in resp
    assert seen == []


# --- warnings ---

@pytest.fixture
def warn():
    write_guards._write_guards.clear()
    write_guards.register_write_guard(lambda i: [f"check {i.path}"])
    yield
    write_guards._write_guards.clear()


def test_warnings_reach_every_tool_response(vault_dir, warn):
    assert json.loads(vault_write("w.md", "x"))["warnings"] == ["check w.md"]
    assert json.loads(vault_write_binary("img/a.png", PNG_1X1, "image/png"))["warnings"] == ["check img/a.png"]
    edit = json.loads(vault_edit("test-note.md", [{"old_text": "test note", "new_text": "edited"}]))
    assert edit["warnings"] == ["check test-note.md"]
    assert json.loads(vault_append("w.md", "more"))["warnings"] == ["check w.md"]
    batch = json.loads(vault_batch_frontmatter_update([{"path": "w.md", "fields": {"a": 1}}]))
    assert batch["results"][0]["warnings"] == ["check w.md"]
    node = json.loads(vault_canvas_add_node("b.canvas", {"type": "text", "text": "t", "x": 0, "y": 0, "width": 1, "height": 1}))
    assert node["warnings"] == ["check b.canvas"]
    edge = json.loads(vault_canvas_add_edge("b.canvas", {"fromNode": node["node"]["id"], "toNode": node["node"]["id"]}))
    assert edge["warnings"] == ["check b.canvas"]
    assert json.loads(vault_daily_note_append("hi"))["warnings"][0].startswith("check ")
    assert json.loads(vault_move("w.md", "w2.md"))["warnings"] == ["check w2.md"]
    assert json.loads(vault_delete("w2.md", confirm=True))["warnings"] == ["check w2.md"]


def test_link_rewrite_warnings_are_keyed_by_file(vault_dir, warn):
    (vault_dir / "linker.md").write_text("See [[test-note]].\n", encoding="utf-8")
    resp = json.loads(vault_move("test-note.md", "moved/renamed.md"))
    assert resp["links"]["warnings"] == {"linker.md": ["check linker.md"]}


def test_silent_guards_add_no_warnings_key(vault_dir, seen):
    assert "warnings" not in json.loads(vault_write("w.md", "x"))
    (vault_dir / "linker.md").write_text("See [[w]].\n", encoding="utf-8")
    assert "warnings" not in json.loads(vault_move("w.md", "w2.md"))["links"]


def test_a_refusal_carries_earlier_warnings(vault_dir):
    write_guards._write_guards.clear()

    def refuse(intent):
        raise WriteRejected("no")

    write_guards.register_write_guard(lambda i: ["first"])
    write_guards.register_write_guard(refuse)
    try:
        resp = json.loads(vault_write("w.md", "x"))
    finally:
        write_guards._write_guards.clear()
    assert resp["rejected"] is True and resp["warnings"] == ["first"]


# --- a veto, never a transform ---

def test_core_writes_its_own_content_whatever_a_guard_does_to_the_intent(vault_dir):
    """Pins the veto contract: even a guard that forces a frozen intent's content changes nothing."""
    write_guards._write_guards.clear()

    def meddle(intent):
        object.__setattr__(intent, "content", "replaced by guard")

    write_guards.register_write_guard(meddle)
    try:
        vault_write("w.md", "original")
        vault_append("w.md", "tail", separator="\n")
        vault_edit("w.md", [{"old_text": "tail", "new_text": "end"}])
    finally:
        write_guards._write_guards.clear()
    assert (vault_dir / "w.md").read_text() == "original\nend"


def test_returning_false_refuses_the_write(vault_dir):
    write_guards._write_guards.clear()
    write_guards.register_write_guard(lambda i: False)
    try:
        resp = json.loads(vault_write("w.md", "x"))
    finally:
        write_guards._write_guards.clear()
    assert resp["rejected"] is True
    assert not (vault_dir / "w.md").exists()


# --- coverage: no write path skips the guards ---

def test_every_vault_write_primitive_consults_the_guards():
    """Guards live in the shared write layer; a primitive that skips them breaks fail-closed."""
    import ast
    import inspect

    from obsidian_vault_mcp import vault

    tree = ast.parse(inspect.getsource(vault))
    functions = {fn.name: fn for fn in ast.walk(tree) if isinstance(fn, ast.FunctionDef)}

    def calls(fn):
        return {
            n.func.id if isinstance(n.func, ast.Name) else getattr(n.func, "attr", None)
            for n in ast.walk(fn) if isinstance(n, ast.Call)
        }

    writers = {"write_file_atomic", "write_bytes_atomic", "write_file_from_path_atomic"}
    # Writes place through _place_atomic, which consults the guards; moves and deletes do it themselves.
    assert {name for name in writers if "_place_atomic" not in calls(functions[name])} == set()
    assert {name for name in ("_place_atomic", "move_path", "delete_path") if "_guard_write" not in calls(functions[name])} == set()
    assert {name for name, fn in functions.items() if "_place_atomic" in calls(fn)} <= writers
    # And nothing outside vault.py places a file in the vault by hand.
    import obsidian_vault_mcp
    from pathlib import Path as _Path

    root = _Path(obsidian_vault_mcp.__file__).parent
    for file in root.rglob("*.py"):
        if file.name != "vault.py":
            assert "_place_atomic" not in file.read_text(encoding="utf-8"), file


# --- adversarial regressions ---

def _create_behind_the_guards_back(vault_dir):
    """A guard that, while approving a create, lets another writer create the file first."""
    def guard(intent):
        if intent.operation == "created":
            (vault_dir / intent.path).write_text("other writer\n")

    write_guards._write_guards.clear()
    write_guards.register_write_guard(guard)


def test_a_create_raced_by_another_writer_is_not_overwritten(vault_dir):
    _create_behind_the_guards_back(vault_dir)
    try:
        resp = json.loads(vault_write("raced.md", "mine"))
        appended = json.loads(vault_append("raced2.md", "mine"))
        node = json.loads(vault_canvas_add_node("raced.canvas", {"type": "text", "text": "t", "x": 0, "y": 0, "width": 1, "height": 1}))
    finally:
        write_guards._write_guards.clear()
    assert "retry" in resp["error"]
    assert (vault_dir / "raced.md").read_text() == "other writer\n"
    assert "retry" in appended["error"] and (vault_dir / "raced2.md").read_text() == "other writer\n"
    assert "retry" in node["error"] and (vault_dir / "raced.canvas").read_text() == "other writer\n"


def test_a_raced_binary_create_says_retry(vault_dir):
    def guard(intent):
        if intent.operation == "created":
            (vault_dir / intent.path).write_bytes(b"other")

    write_guards._write_guards.clear()
    write_guards.register_write_guard(guard)
    try:
        resp = json.loads(vault_write_binary("r.png", PNG_1X1, "image/png", overwrite=True))
        create_only = json.loads(vault_write_binary("r2.png", PNG_1X1, "image/png"))
    finally:
        write_guards._write_guards.clear()
    assert "retry" in resp["error"] and (vault_dir / "r.png").read_bytes() == b"other"
    # Create-only was asked for, and the file exists: say so, as vault_write does.
    assert "already exists" in create_only["error"] and (vault_dir / "r2.png").read_bytes() == b"other"


def test_guarded_create_without_hardlinks_fails_cleanly(vault_dir, seen, monkeypatch):
    """An approved create is placed create-only with os.link. Where a filesystem refuses
    links, it fails without writing anything; the stock server (no guards) is unaffected."""
    import errno as _errno

    def no_link(*args, **kwargs):
        raise OSError(_errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "link", no_link)
    assert "error" in json.loads(vault_write("fresh.md", "hello"))
    assert not (vault_dir / "fresh.md").exists()
    assert not [p for p in vault_dir.iterdir() if p.suffix == ".tmp"]
    write_guards._write_guards.clear()
    assert json.loads(vault_write("fresh.md", "hello"))["created"] is True


def test_renaming_to_md_shows_the_guard_the_content(vault_dir, seen):
    (vault_dir / "notes.txt").write_text("plain text\n")
    vault_move("notes.txt", "notes.md")
    assert seen == [("moved", "notes.md", "plain text\n")]


def test_unserialisable_rejection_still_returns_a_clean_refusal(vault_dir):
    write_guards._write_guards.clear()

    def guard(intent):
        raise WriteRejected({"errors": {"E1"}})

    write_guards.register_write_guard(guard)
    try:
        batch = json.loads(vault_batch_frontmatter_update([{"path": "test-note.md", "fields": {"a": 1}}]))
    finally:
        write_guards._write_guards.clear()
    assert batch["results"][0]["rejected"] is True
