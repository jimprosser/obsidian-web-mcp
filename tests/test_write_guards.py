"""Tests for the write-guard seam (register_write_guard + run_write_guards + _guard_write).

The pre-write counterpart of the write-event seam: a process-global registry that is a
true no-op with zero guards, consults guards in registration order with one frozen
WriteIntent, lets a guard refuse by raising WriteRejected or approve with warnings by
returning a list of strings, and FAILS CLOSED on anything else.
"""

import dataclasses
import os

import pytest

from obsidian_vault_mcp import write_guards
from obsidian_vault_mcp.write_guards import WriteIntent, WriteRejected


@pytest.fixture(autouse=True)
def _clear_guards():
    """Each test starts with an empty registry (it is process-global)."""
    write_guards._write_guards.clear()
    yield
    write_guards._write_guards.clear()


def test_run_with_no_guards_is_a_noop():
    assert not write_guards._has_write_guards()
    assert write_guards.run_write_guards(WriteIntent("created", "a.md", "body")) == []


def test_guard_receives_the_intent():
    seen = []
    write_guards.register_write_guard(seen.append)
    intent = WriteIntent("moved", "b.md", "text", source="a.md")

    write_guards.run_write_guards(intent)

    assert write_guards._has_write_guards()
    assert seen == [intent]


def test_guards_run_in_registration_order_and_first_refusal_wins():
    order = []

    def first(intent):
        order.append("first")

    def second(intent):
        order.append("second")
        raise WriteRejected({"errors": ["nope"]})

    def third(intent):
        order.append("third")

    for g in (first, second, third):
        write_guards.register_write_guard(g)

    with pytest.raises(WriteRejected) as exc:
        write_guards.run_write_guards(WriteIntent("created", "x.md", ""))

    assert order == ["first", "second"]
    assert exc.value.payload == {"errors": ["nope"]}


def test_warnings_are_collected_in_order():
    write_guards.register_write_guard(lambda i: ["one"])
    write_guards.register_write_guard(lambda i: None)
    write_guards.register_write_guard(lambda i: ["two", "three"])

    assert write_guards.run_write_guards(WriteIntent("created", "x.md", "")) == ["one", "two", "three"]


def test_refusal_carries_warnings_from_earlier_guards():
    def refuse(intent):
        raise WriteRejected({"errors": ["bad"]})

    write_guards.register_write_guard(lambda i: ["earlier"])
    write_guards.register_write_guard(refuse)

    with pytest.raises(WriteRejected) as exc:
        write_guards.run_write_guards(WriteIntent("created", "x.md", ""))

    assert exc.value.warnings == ["earlier"]
    assert exc.value.response("x.md")["warnings"] == ["earlier"]


def test_crashing_guard_fails_closed(caplog):
    def broken(intent):
        raise RuntimeError("boom")

    write_guards.register_write_guard(lambda i: ["kept"])
    write_guards.register_write_guard(broken)

    with pytest.raises(WriteRejected) as exc:
        write_guards.run_write_guards(WriteIntent("created", "x.md", ""))

    assert exc.value.payload == {"reason": "write guard failed: RuntimeError"}
    assert exc.value.warnings == ["kept"]
    assert isinstance(exc.value.__cause__, RuntimeError)
    assert "broken" in caplog.text


@pytest.mark.parametrize("returned", [False, True, 0, "no", {"warnings": ["x"]}, ["ok", 1], ("a",)])
def test_any_other_return_value_refuses(returned):
    write_guards.register_write_guard(lambda i: returned)

    with pytest.raises(WriteRejected) as exc:
        write_guards.run_write_guards(WriteIntent("created", "x.md", ""))

    assert exc.value.payload["reason"].startswith("write guard failed: returned ")


def test_coroutine_function_is_refused_at_registration():
    async def guard(intent):
        return None

    class AsyncCallable:
        async def __call__(self, intent):
            return None

    for g in (guard, AsyncCallable()):
        with pytest.raises(TypeError, match="synchronous"):
            write_guards.register_write_guard(g)
    assert not write_guards._has_write_guards()


def test_a_coroutine_returned_anyway_refuses_without_leaking(recwarn):
    async def inner():
        return None

    write_guards.register_write_guard(lambda i: inner())

    with pytest.raises(WriteRejected):
        write_guards.run_write_guards(WriteIntent("created", "x.md", ""))
    assert not [w for w in recwarn if "never awaited" in str(w.message)]


def test_non_callable_is_refused_at_registration():
    with pytest.raises(TypeError):
        write_guards.register_write_guard("not a guard")


def test_intent_is_frozen():
    intent = WriteIntent("updated", "a.md", "text")
    with pytest.raises(dataclasses.FrozenInstanceError):
        intent.content = "other"


def test_rejected_response_shape():
    exc = WriteRejected({"errors": [{"code": "E1"}], "mode": "block"})
    assert exc.response("a.md") == {
        "error": "write rejected by guard",
        "path": "a.md",
        "rejected": True,
        "errors": [{"code": "E1"}],
        "mode": "block",
    }


def test_payload_cannot_override_core_keys():
    exc = WriteRejected({"path": "elsewhere.md", "rejected": False, "error": "fine", "extra": 1})
    response = exc.response("a.md")
    assert response["path"] == "a.md" and response["rejected"] is True
    assert response["error"] == "write rejected by guard" and response["extra"] == 1


def test_rejected_accepts_a_plain_reason():
    exc = WriteRejected("protected note")
    assert str(exc) == "protected note"
    assert exc.response("a.md")["reason"] == "protected note"
    assert WriteRejected().payload == {}
    assert "warnings" not in WriteRejected().response("a.md")


# --- _guard_write: canonical paths and pre-checks ---

@pytest.fixture
def seen(vault_dir):
    calls = []
    write_guards.register_write_guard(calls.append)
    return calls


def test_guard_write_with_no_guards_touches_nothing(vault_dir):
    # A path that would fail validation proves no resolution happens with zero guards.
    assert write_guards._guard_write(".hidden/x.md", "text") is True


def test_guard_write_infers_created_and_updated(vault_dir, seen):
    write_guards._guard_write("new.md", "a")
    write_guards._guard_write("test-note.md", "b")
    assert [(i.operation, i.path) for i in seen] == [("created", "new.md"), ("updated", "test-note.md")]


def test_guard_write_canonicalises_paths(vault_dir, seen):
    (vault_dir / "Protected").mkdir()
    (vault_dir / "Protected" / "secret.md").write_text("x")
    os.symlink(vault_dir / "Protected", vault_dir / "alias")

    write_guards._guard_write("alias/secret.md", "y")
    write_guards._guard_write("Protected//secret.md", "y")
    write_guards._guard_write("b.md", None, operation="moved", source="alias/secret.md")

    assert [i.path for i in seen] == ["Protected/secret.md", "Protected/secret.md", "b.md"]
    assert seen[2].source == "Protected/secret.md"


def test_guard_write_skips_a_delete_of_a_missing_file(vault_dir, seen):
    assert write_guards._guard_write("missing.md", operation="deleted") is True
    assert seen == []


def test_guard_write_consults_a_create_only_write_over_an_existing_file(vault_dir, seen):
    assert write_guards._guard_write("test-note.md", "x", overwrite=False) is False
    assert [(i.operation, i.path) for i in seen] == [("created", "test-note.md")]


def test_guard_write_still_validates_the_path(vault_dir, seen):
    with pytest.raises(ValueError):
        write_guards._guard_write("../outside.md", "x")
    assert seen == []


def test_an_approved_create_is_placed_create_only(vault_dir, seen):
    """So a file another writer puts there after the guard ran is never overwritten as a 'create'."""
    assert write_guards._guard_write("new.md", "a") is False
    assert write_guards._guard_write("test-note.md", "b") is True
    assert write_guards._guard_write("new.md", "a", overwrite=False) is False


def test_unserialisable_payload_keys_are_dropped_alone(caplog):
    exc = WriteRejected({"errors": ["status missing"], "ctx": {"E1"}, "reason": "bad"})
    assert exc.payload == {"errors": ["status missing"], "reason": "bad"}
    assert "ctx" in caplog.text
    assert WriteRejected({"errors": object()}).payload == {}


def test_non_string_rejection_warnings_are_dropped():
    exc = WriteRejected("no", warnings=["kept", object(), 3])
    assert exc.warnings == ["kept"]


def test_payload_warnings_key_is_owned_by_core():
    assert "warnings" not in WriteRejected({"warnings": "not a list"}).response("a.md")
    assert WriteRejected({"warnings": "x"}, ["real"]).response("a.md")["warnings"] == ["real"]
