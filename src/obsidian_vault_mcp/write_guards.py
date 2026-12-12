"""In-process write-guard seam: the pre-write counterpart of ``write_events``.

Lets an extension VETO a vault mutation before it touches disk -- a schema check, a
protected-path rule, a secrets scan -- or approve it with warnings the agent sees in the
tool's response. The write listener in ``write_events`` runs after the write lands and so
can only react; this seam runs before and can refuse. Core stays a no-op callback list:
with zero guards no write does extra work and the stock server's behaviour is unchanged.

Guards are consulted in the shared write layer (``vault.write_file_atomic``,
``write_bytes_atomic``, ``write_file_from_path_atomic``, ``move_path``, ``delete_path``),
not in the tools, so every write through those functions is guarded: the MCP tools, a
signed-upload commit, a move's link rewrites, and an extension or timer that writes
through them.

A guard receives one frozen ``WriteIntent`` and answers in one of three ways::

    def overlaps(path, root="Templates"):
        # Whole components, either way round: a directory move or delete names only the
        # directory, and a move's source matters as much as its destination.
        return path is not None and (path == root or path.startswith(root + "/") or root.startswith(path + "/"))

    def guard(intent):
        if overlaps(intent.path) or overlaps(intent.source):
            raise WriteRejected("Templates/ is read-only")    # refuse
        if isinstance(intent.content, str) and "status:" not in intent.content:
            return ["status missing"]                          # approve, with warnings
        return None                                            # approve

    register_write_guard(guard)

It is a veto, never a transform: core writes the content it computed itself. Unlike a
listener, a guard FAILS CLOSED: any other exception or return value refuses the write, and
a coroutine function is refused at registration.

A guard is a policy check that runs in trusted, in-process code; it is not a security
boundary. It shares the server's process and permissions, and anything that can register
a guard can already write the vault directly. It must be free of side effects, since a
guard can be consulted for a write that then does not happen (a dry run, a move refused
over another file's rewrite), and it must not log note content.
"""

import inspect
import logging
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

from . import config
from .serialization import dumps

logger = logging.getLogger(__name__)

# Registered at startup (before serving), consulted during request handling.
_write_guards: list = []


@dataclass(frozen=True)
class WriteIntent:
    """The mutation a guard is asked to approve.

    operation: "created" | "updated" | "moved" | "deleted".
    path:      vault-relative and canonical (symlinks resolved): where the write lands; for
               a delete, what is deleted.
    content:   the full resulting text, or bytes for a binary write; the source text for a
               moved ``.md``, or the source file's absolute ``Path`` when it does not read
               as a note (a binary renamed to ``.md``, say); a signed upload's staged file
               as a ``Path`` (outside the vault), so a large upload is not loaded into
               memory; ``None`` for a delete, a directory move and any other move. Never
               text a content extractor produced for a binary.
    source:    where the before-state is when it isn't at ``path``: for "moved", the
               canonical source path; for an "updated" link rewrite of a file that moves
               with the move, consulted before the move lands, the file's canonical
               current path (``path`` is where it will be). Otherwise ``None``.

    When a guard runs, nothing has changed on disk. The before-state is always at
    ``intent.source or intent.path``: the old content for an "updated", the file still in
    place for a "moved", and nothing for a "created". A guard that compares before and
    after (refusing a write that makes a note worse, say) reads it from there and needs
    no state of its own.

    It is a snapshot: another writer can change the file between the guard's read and
    the write landing, so a before/after rule decides on the state it saw.

    Canonical means symlinks resolved, nothing more: on a case-insensitive filesystem
    compare casefolded, or ``templates/x.md`` and ``Templates/x.md`` are the same file.

    A directory move or delete names the directory alone, not the files under it, so a
    path rule must treat ``path`` and ``source`` as possible ancestors of what it protects.
    """

    operation: str
    path: str
    content: str | bytes | Path | None = None
    source: str | None = None


def _serialisable(payload: dict) -> dict:
    """The payload minus any key whose value can't go in a JSON response.

    An unserialisable value would turn a clean refusal into a crash, possibly after part of
    the operation (a batch) had landed.
    """
    kept = {}
    for key, value in payload.items():
        try:
            dumps({key: value})
        except (TypeError, ValueError):
            logger.warning("Write guard payload key %r is not JSON-serialisable; dropped", key)
            continue
        kept[key] = value
    return kept


class CreateRaced(FileExistsError):
    """A create the guards approved lost to another writer, so it was not placed.

    Raised by the write layer, which alone knows it placed the file create-only because
    the guards approved a "created". The message tells the caller to retry.
    """

    def __init__(self, path: str):
        super().__init__(f"{path} was created by another write while this one was checked; retry it.")


class WriteRejected(Exception):
    """Raised by a write guard to refuse a mutation.

    ``payload`` is a dict merged into the tool's error response (e.g. ``{"errors": [...]}``);
    a plain string becomes ``{"reason": <string>}``. ``warnings`` are those returned by
    guards consulted before the refusal; core fills them in.
    """

    def __init__(self, payload=None, warnings=None):
        if payload is None:
            payload = {}
        elif not isinstance(payload, dict):
            payload = {"reason": str(payload)}
        self.payload = _serialisable(payload)
        self.warnings = [w for w in warnings or [] if isinstance(w, str)]
        super().__init__(str(self.payload.get("reason") or "write rejected by guard"))

    def response(self, path: str) -> dict:
        """The error response a tool returns for this rejection; core keys win over the payload."""
        result = {**self.payload, "error": str(self), "path": path, "rejected": True}
        result.pop("warnings", None)  # core owns the key: always list[str], present only when non-empty
        return _with_warnings(result, self.warnings)


def register_write_guard(callback) -> None:
    """Register a ``callback(intent: WriteIntent) -> None | list[str]`` consulted before a write.

    Raise ``WriteRejected`` to refuse; return ``None`` to approve, or a list of strings to
    approve with warnings. With no guards registered this seam is a no-op.
    """
    if not callable(callback):
        raise TypeError("a write guard must be callable")
    if inspect.iscoroutinefunction(callback) or inspect.iscoroutinefunction(getattr(callback, "__call__", None)):
        raise TypeError("a write guard must be synchronous; an un-awaited coroutine would approve every write")
    _write_guards.append(callback)


def _has_write_guards() -> bool:
    """True when at least one guard is registered."""
    return bool(_write_guards)


def _refuse(guard, intent: WriteIntent, reason: str, warnings: list) -> WriteRejected:
    # The path and the failure's type only: never the content, nor the exception's message,
    # which may quote it.
    logger.error(
        "Write guard %s refused %s %s: %s", getattr(guard, "__name__", guard), intent.operation, intent.path, reason
    )
    return WriteRejected({"reason": f"write guard failed: {reason}"}, warnings)


def run_write_guards(intent: WriteIntent) -> list[str]:
    """Consult every guard in registration order and return their warnings.

    Raises ``WriteRejected`` on the first refusal, carrying the warnings gathered so far.
    Core calls this from the shared write layer, so a write through ``vault`` is already
    guarded. Call it yourself only for a write that bypasses that layer, passing a
    canonical path, and place an approved "created" write create-only, as core does.
    """
    warnings: list[str] = []
    for guard in _write_guards:
        try:
            result = guard(intent)
        except WriteRejected as e:
            if not warnings:
                raise
            # A new exception, not e with warnings added: a guard may raise one prebuilt
            # instance every time, and these warnings belong to this write alone.
            raise WriteRejected(e.payload, warnings + e.warnings) from e
        except Exception as e:
            raise _refuse(guard, intent, type(e).__name__, warnings) from e
        if result is None:
            continue
        if isinstance(result, list) and all(isinstance(w, str) for w in result):
            warnings.extend(result)
            continue
        if inspect.iscoroutine(result):
            result.close()  # never awaited; close it so it doesn't warn at garbage collection
        raise _refuse(guard, intent, f"returned {type(result).__name__}, not None or list[str]", warnings)
    return warnings


# --- core plumbing: how the write layer consults the guards ---

# Warnings from guarded writes made while a tool collects them (see _collect_warnings).
_collected: ContextVar[list | None] = ContextVar("write_guard_warnings", default=None)
# Intents the guards have already approved in this call, with their warnings (see _preapproved).
_approved: ContextVar[dict | None] = ContextVar("write_guard_approved", default=None)


@contextmanager
def _collect_warnings():
    """Gather the warnings of every guarded write made inside the block, for the tool's response.

    The write layer has no response to put them in, so it hands them up through this. A
    write made with no collector active (an extension's own write) drops its warnings.
    """
    token = _collected.set([])
    try:
        yield _collected.get()
    finally:
        _collected.reset(token)


@contextmanager
def _preapproved(approved: dict):
    """Skip the guards, once each, for writes the block makes exactly as already approved.

    ``approved`` maps each approved intent to its warnings. A move consults the guards for
    itself and every link rewrite before anything lands, so a refused rewrite can refuse
    the whole move. The writes that follow match those intents and are not put to the
    guards a second time; their stored warnings go to the collector as a fresh consult's
    would. A write that no longer matches (the file changed in between) is consulted afresh.
    """
    token = _approved.set(dict(approved))
    try:
        yield
    finally:
        _approved.reset(token)


def _canonical(resolved: Path) -> str:
    return resolved.relative_to(config.VAULT_PATH.resolve()).as_posix()


def _intent(
    path: str,
    content=None,
    *,
    operation: str | None = None,
    source: str | None = None,
    overwrite: bool = True,
    resolved: Path | None = None,
) -> WriteIntent | None:
    """The intent for a write to ``path``, or None when the write will be refused anyway.

    Paths are made canonical; pass ``resolved`` when the caller already resolved ``path``.
    ``operation`` defaults to ``updated`` or ``created`` by whether the file exists now.
    A create-only write (``overwrite=False``) is always a "created", even over a file that
    exists: it can only ever create, and that file may be gone by the time it is placed.
    Not put to the guards: a delete of a missing file.
    """
    from .vault import resolve_vault_path  # vault imports this module

    if resolved is None:
        resolved = resolve_vault_path(path)
    if not overwrite:
        operation = operation or "created"
    elif operation is None:
        operation = "updated" if resolved.exists() else "created"
    elif operation == "deleted" and not resolved.exists():
        return None
    canonical_source = _canonical(resolve_vault_path(source)) if source is not None else None
    return WriteIntent(operation, _canonical(resolved), content, canonical_source)


def _guard_write(
    path: str,
    content=None,
    *,
    operation: str | None = None,
    source: str | None = None,
    overwrite: bool = True,
    resolved: Path | None = None,
) -> bool:
    """Consult the guards for a write to ``path``; return how the file may be placed.

    Called by the write layer in ``vault``. With no guards registered it returns before
    touching disk. Warnings go to the active collector, if any.

    Returns the ``overwrite`` to place the file with. Guards approved a "created" write,
    so it must not replace a file another writer put there in the meantime; it is placed
    create-only, and that writer's file makes it fail rather than be overwritten.
    """
    if not _write_guards:
        return overwrite
    intent = _intent(path, content, operation=operation, source=source, overwrite=overwrite, resolved=resolved)
    if intent is None:
        return overwrite
    approved = _approved.get()
    if approved is not None and intent in approved:
        warnings = approved.pop(intent)
    else:
        warnings = run_write_guards(intent)
    sink = _collected.get()
    if sink is not None:
        sink.extend(warnings)
    return overwrite and intent.operation != "created"


def _with_warnings(result: dict, warnings: list) -> dict:
    """Add ``warnings`` to a tool response when there are any; otherwise leave it unchanged."""
    if warnings:
        result["warnings"] = warnings
    return result
