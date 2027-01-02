"""vault_batch_frontmatter_update changes the fields it was given and nothing else.

It wrote the whole note back through python-frontmatter, which reads YAML 1.1 and emits
its own formatting. Setting `status` turned an untouched `time: 12:30` into 750 and
`code: 01234` into 668, dropped comments, sorted the keys and stripped the body's leading
indent and trailing newline. A note that opened with text between two horizontal rules
lost that text.

Every case goes through the registered tool.
"""

import asyncio
import json

import pytest

from obsidian_vault_mcp import server

NOTE = """\
---
title: "Trip"
status: todo # todo, doing or done
publish: yes
time: 12:30
code: 01234
isbn: "0123"
tags: [a, b]
up:
summary: a line that is well past the eighty columns where PyYAML would fold it onto a second line
steps: |
  one
  ---
  two
---

    indented code

last line

"""


def update(path: str, fields: dict) -> dict:
    result = asyncio.run(
        server.mcp.call_tool("vault_batch_frontmatter_update", {"updates": [{"path": path, "fields": fields}]})
    )
    if isinstance(result, tuple):
        result = result[0]
    payload = json.loads("".join(getattr(block, "text", "") for block in result))
    return payload["results"][0]


def test_only_the_given_field_changes(vault_dir):
    (vault_dir / "n.md").write_bytes(NOTE.encode("utf-8"))

    result = update("n.md", {"status": "done"})

    assert result == {"path": "n.md", "updated": True}
    expected = NOTE.replace("status: todo #", "status: done #")
    assert (vault_dir / "n.md").read_bytes().decode("utf-8") == expected


def test_new_fields_are_added_after_the_existing_ones(vault_dir):
    (vault_dir / "n.md").write_text("---\nz: 1\n---\nbody\n", encoding="utf-8")

    update("n.md", {"tags": ["x", "y"], "area": "home"})

    assert (vault_dir / "n.md").read_text(encoding="utf-8") == (
        "---\nz: 1\ntags:\n  - x\n  - y\narea: home\n---\nbody\n"
    )


def test_a_note_without_frontmatter_keeps_its_body(vault_dir):
    body = "    indented code\n\nlast line\n"
    (vault_dir / "n.md").write_text(body, encoding="utf-8")

    update("n.md", {"status": "done"})

    assert (vault_dir / "n.md").read_text(encoding="utf-8") == f"---\nstatus: done\n---\n{body}"


def test_values_read_back_as_they_were_given(vault_dir):
    """Including strings that a YAML 1.1 reader would take for another type."""
    (vault_dir / "n.md").write_text("---\na: 1\n---\nbody\n", encoding="utf-8")
    fields = {
        "time": "12:30",
        "answer": "yes",
        "empty": "",
        "nothing": None,
        "flag": True,
        "link": "[[Note|alias]]",
        "colon": "a: b # c",
        "lines": "one\ntwo\n",
        "nested": {"list": [1, 2.5, "3"]},
    }

    assert update("n.md", fields)["updated"] is True

    note = json.loads(server.vault_read("n.md"))
    assert note["frontmatter"] == {"a": 1, **fields}


@pytest.mark.parametrize("note", [
    "---\n\nText between two rules.\n\n---\n\nMore text.\n",
    "---\n- a\n- b\n---\nbody\n",
    "---\nstatus: todo\n\nA block that is never closed.\n",
    "---\nstatus: [todo\n---\nbody\n",
    "---\ntitle: {{title}}\n---\nbody\n",
], ids=["text between rules", "list", "unclosed", "invalid yaml", "template placeholder"])
def test_a_note_whose_fields_cannot_be_read_is_left_alone(vault_dir, note):
    (vault_dir / "n.md").write_text(note, encoding="utf-8")

    result = update("n.md", {"status": "done"})

    assert result["updated"] is False
    assert result["error"]
    assert (vault_dir / "n.md").read_text(encoding="utf-8") == note
