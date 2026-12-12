"""Management tools for the Obsidian vault MCP server."""

import logging
from dataclasses import replace

from ..links import update_links_for_move
from ..serialization import dumps
from ..vault import check_move, delete_path, list_directory, move_path, moved_content
from ..write_events import fire_write
from ..write_guards import (
    WriteIntent,
    WriteRejected,
    _collect_warnings,
    _has_write_guards,
    _intent,
    _preapproved,
    _with_warnings,
    run_write_guards,
)

logger = logging.getLogger(__name__)


def vault_list(
    path: str = "",
    depth: int = 1,
    include_files: bool = True,
    include_dirs: bool = True,
    pattern: str | None = None,
) -> str:
    """List directory contents in the vault."""
    try:
        items = list_directory(
            path,
            depth=depth,
            include_files=include_files,
            include_dirs=include_dirs,
            pattern=pattern,
        )
        return dumps({"items": items, "total": len(items)})
    except ValueError as e:
        return dumps({"error": str(e)})
    except FileNotFoundError:
        return dumps({"error": f"Directory not found: {path}"})
    except Exception as e:
        logger.error(f"vault_list error: {e}")
        return dumps({"error": str(e)})


def _consult_move(source: str, destination: str, rewrites: dict) -> tuple[WriteIntent, dict, dict]:
    """Put a move, and every link rewrite it will make, to the write guards before it lands.

    ``rewrites`` maps each file a rewrite will change, by its post-move path, to its
    current path and new text (from a dry run of update_links_for_move). A refused rewrite
    refuses the whole move: half a rename, with links left pointing at the old path, is
    worse than none. A file that moves with the move is put to the guards with ``source``
    at its current path, where its before-state is.

    Returns the move's intent; every approved intent with its warnings, for
    ``_preapproved``; and each rewrite's warnings keyed like ``rewrites`` (the walk's
    path, as the summary's ``diffs`` and ``files`` are). Raises WriteRejected for the move
    itself, or _RewritesRefused listing each refused rewrite.
    """
    move = _intent(destination, moved_content(source, destination), operation="moved", source=source)
    approved = {move: run_write_guards(move)}
    by_rel = {}
    refused = []
    for rel, (current, text) in rewrites.items():
        intent = _intent(rel, text, operation="updated", source=current if current != rel else None)
        try:
            # Keyed without source: once the move has landed, the rewrite is an ordinary
            # update of the file at its new path, and that is the intent its write makes.
            approved[replace(intent, source=None)] = by_rel[rel] = run_write_guards(intent)
        except WriteRejected as e:
            refused.append(e.response(rel))
    if refused:
        raise _RewritesRefused(refused, approved[move])
    return move, approved, {rel: w for rel, w in by_rel.items() if w}


class _RewritesRefused(WriteRejected):
    """A guard refused one or more of a move's link rewrites, so the move is refused."""

    def __init__(self, refused: list, warnings: list):
        super().__init__(
            {"reason": f"{len(refused)} link rewrite(s) refused by a write guard; nothing was moved",
             "links": {"refused": refused}},
            warnings,
        )


def vault_move(source: str, destination: str, create_dirs: bool = True, dry_run: bool = False) -> str:
    """Move or rename a file or directory within the vault.

    Every reference to the moved note is repointed afterwards, the way Obsidian
    does on a rename: a link that followed the note before the move follows it
    after. The rewrite runs after the move and never undoes it, so if it fails
    the summary says so and the move still stands.

    With write guards registered, the move and every rewrite it needs are put to the
    guards first; a refusal of either refuses the move, and nothing is written.

    dry_run moves nothing and writes nothing. It checks the move would be allowed
    (write guards included) and returns the same links summary plus a diff for each
    file, so the caller sees how many notes a move would edit before making it.
    """
    try:
        approved = {}
        if dry_run or _has_write_guards():
            check_move(source, destination, create_dirs)  # validate before any guard sees the path
            rewrites = {} if _has_write_guards() else None
            preview = update_links_for_move(source, destination, dry_run=True, contents=rewrites)
            warnings = []
            if rewrites is not None:
                if preview.get("error"):
                    # The preview stopped short, so some rewrites went unchecked; a guard
                    # refusing one after the move lands would leave half a rename.
                    raise WriteRejected(
                        f"links could not be checked before the move ({preview['error']}); nothing was moved"
                    )
                move, approved, link_warnings = _consult_move(source, destination, rewrites)
                warnings = approved[move]
                if link_warnings:
                    preview["warnings"] = link_warnings
            if dry_run:
                return dumps(_with_warnings({
                    "source": source,
                    "destination": destination,
                    "moved": False,
                    "dry_run": True,
                    "links": preview,
                }, warnings))

        # Approved writes skip the guards and report the warnings they were approved with.
        with _preapproved(approved):
            with _collect_warnings() as warnings:
                moved = move_path(source, destination, create_dirs=create_dirs)
            if moved:
                fire_write("moved", [source, destination])
            result = _with_warnings({"source": source, "destination": destination, "moved": moved}, warnings)

            if moved:
                summary = update_links_for_move(source, destination)
                result["links"] = summary
                if summary["files_updated"]:
                    fire_write("updated", summary["files"])
        return dumps(result)
    except WriteRejected as e:
        result = {**e.response(destination), "source": source, "destination": destination, "moved": False}
        if dry_run:
            result["dry_run"] = True
        return dumps(result)
    except ValueError as e:
        return dumps({"error": str(e), "source": source, "destination": destination})
    except Exception as e:
        logger.error(f"vault_move error: {e}")
        return dumps({"error": str(e), "source": source, "destination": destination})


def vault_delete(path: str, confirm: bool = False) -> str:
    """Delete a file by moving it to .trash/ in the vault."""
    if not confirm:
        return dumps({
            "error": "Set confirm=true to execute deletion. Files are moved to .trash/, not hard deleted.",
            "path": path,
        })

    try:
        with _collect_warnings() as warnings:
            deleted = delete_path(path)
        if deleted:
            fire_write("deleted", [path])
        return dumps(_with_warnings({"path": path, "deleted": deleted}, warnings))
    except WriteRejected as e:
        return dumps({**e.response(path), "deleted": False})
    except ValueError as e:
        return dumps({"error": str(e), "path": path})
    except Exception as e:
        logger.error(f"vault_delete error: {e}")
        return dumps({"error": str(e), "path": path})
