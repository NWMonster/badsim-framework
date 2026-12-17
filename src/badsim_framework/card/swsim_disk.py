"""swSIM's disk JSON (``usim.json``): file layouts are learned from it, dumps written in it.

The format is swSIM's (``lib/swicc/src/fs/diskjs.c``): a ``{"disk": [...]}`` document of MF,
ADF and DF nodes, each holding EFs with their contents.  ``gsm.json`` has the same form.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from badsim_framework.card.spec import (
    TYPE_CYCLIC,
    TYPE_LINEAR_FIXED,
    TYPE_TRANSPARENT,
    EfSpec,
    ReadResult,
    Spec,
)

logger = logging.getLogger(__name__)

#: spec EF type -> swsim disk JSON item type.
SPEC_TO_SWICC_TYPE: dict[str, str] = {
    TYPE_TRANSPARENT: "file_ef_transparent",
    TYPE_LINEAR_FIXED: "file_ef_linear-fixed",
    TYPE_CYCLIC: "file_ef_cyclic",
}

#: swsim disk JSON item type -> spec EF type.
SWICC_TO_SPEC_TYPE: dict[str, str] = {v: k for k, v in SPEC_TO_SWICC_TYPE.items()}


def _hex_size(contents: Any) -> int | None:
    """Byte size of a swsim 'hex' contents object, or ``None`` if unknown."""
    if isinstance(contents, dict) and isinstance(contents.get("contents"), str):
        return len(contents["contents"]) // 2
    return None


def walk_swsim_disk(disk_json: dict[str, Any], *, source: str) -> Spec:
    """Walk a swsim disk JSON (usim.json/gsm.json) and build a read Spec."""
    spec = Spec()
    for root in disk_json.get("disk", []):
        root_type = root.get("type")
        if root_type == "file_mf":
            root_path = root.get("id", "3F00")
            name = root.get("meta", {}).get("name") or "MF"
            spec.directories[root_path] = {"name": name}
            _walk_folder(root.get("contents") or [], root_path, spec, source)
        elif root_type == "file_adf":
            aid_obj = root.get("name") or {}
            aid = aid_obj.get("contents", "")
            root_path = f"ADF:{aid}"
            name = root.get("meta", {}).get("name") or f"ADF.{aid}"
            spec.directories[root_path] = {"name": name, "aid": aid}
            _walk_folder(root.get("contents") or [], root_path, spec, source)
        elif root_type == "file_df":
            logger.warning("%s: top-level DF outside of MF skipped: %s", source, root)
    return spec


def _walk_folder(contents: list[Any], dir_path: str, spec: Spec, source: str) -> None:
    for item in contents:
        item_type = item.get("type")
        if item_type in ("file_df", "file_mf", "file_adf"):
            fid = item.get("id")
            if not fid:
                continue
            child_path = f"{dir_path}/{fid}"
            name = item.get("meta", {}).get("name") or f"DF-{fid}"
            spec.directories[child_path] = {"name": name}
            _walk_folder(item.get("contents") or [], child_path, spec, source)
        elif item_type in SWICC_TO_SPEC_TYPE:
            spec.files.append(_entry_from_swsim_item(item, dir_path, source))


def _entry_from_swsim_item(item: dict[str, Any], dir_path: str, source: str) -> EfSpec:
    ftype = SWICC_TO_SPEC_TYPE[item["type"]]
    entry = EfSpec(
        id=item.get("id", "0000"),
        path=dir_path,
        name=item.get("meta", {}).get("name") or "",
        type=ftype,
        sid=item.get("sid"),
    )
    contents = item.get("contents")
    if ftype == TYPE_TRANSPARENT:
        entry.size = _hex_size(contents)
    else:
        rcrd_size = item.get("rcrd_size")
        if isinstance(rcrd_size, int):
            entry.rcrd_size = rcrd_size
        if isinstance(contents, list) and contents:
            entry.max_records = len(contents)
    return entry


def learn_from_swsim_data(paths: list[Path]) -> Spec:
    """Learn the file layout from swsim disk JSON files and/or directories."""
    json_files: list[Path] = []
    for path in paths:
        if path.is_dir():
            json_files.extend(sorted(path.glob("*.json")))
        else:
            json_files.append(path)
    if not json_files:
        raise FileNotFoundError(f"No swsim disk JSON files found in: {paths}")

    merged = Spec()
    seen: set[tuple[str, str]] = set()
    for json_file in json_files:
        with json_file.open("r", encoding="utf-8") as f:
            disk_json = json.load(f)
        source = str(json_file)
        spec = walk_swsim_disk(disk_json, source=source)
        merged.directories.update(spec.directories)
        for entry in spec.files:
            key = (entry.path, entry.id)
            if key in seen:
                logger.debug("%s: duplicate %s in %s skipped", source, key, source)
                continue
            seen.add(key)
            merged.files.append(entry)
    return merged


def build_disk_json(results: list[ReadResult], spec: Spec | None = None) -> dict[str, Any]:
    """Assemble read results into a swsim disk JSON (usim.json style)."""
    trees: dict[str, dict[str, Any]] = {}
    adf_counter = 0
    for result in results:
        entry = result.entry
        parts = entry.dir_parts
        if not parts:
            logger.warning("Skipping %s: empty path", entry.display_name)
            continue
        root_key = parts[0]
        tree = trees.get(root_key)
        if tree is None:
            if root_key.upper().startswith("ADF:"):
                adf_counter += 1
            tree = _make_tree_node(root_key, spec, adf_index=adf_counter)
            trees[root_key] = tree

        folder = tree["contents"]
        cur_path = root_key
        for part in parts[1:]:
            cur_path = f"{cur_path}/{part}"
            folder = _get_or_create_df(folder, part, cur_path, spec)

        node = _make_ef_node(result)
        existing = {c.get("id") for c in folder if isinstance(c, dict)}
        if entry.id in existing:
            logger.warning("Duplicate result for %s/%s overwritten", entry.path, entry.id)
            folder[:] = [c for c in folder if c.get("id") != entry.id]
        folder.append(node)
    return {"disk": list(trees.values())}


def _make_tree_node(root_key: str, spec: Spec | None, *, adf_index: int = 1) -> dict[str, Any]:
    dir_path = root_key
    name = spec.dir_name(dir_path, root_key) if spec else f"DF-{root_key}"
    if root_key.upper().startswith("ADF:"):
        aid = root_key[4:].upper()
        if spec and dir_path not in spec.directories:
            name = "ADF.USIM" if aid.startswith("A0000000871002") else f"ADF.{aid[:14]}"
        return {
            "meta": {"name": name},
            "type": "file_adf",
            "id": f"FF{adf_index:02X}",
            "name": {"type": "hex", "contents": aid},
            "contents": [],
        }
    is_unnamed_mf = root_key == "3F00" and not (spec and dir_path in spec.directories)
    return {
        "meta": {"name": "MF" if is_unnamed_mf else name},
        "type": "file_mf" if root_key == "3F00" else "file_df",
        "id": root_key,
        "name": {
            "type": "ascii",
            "contents": ("MF" if root_key == "3F00" and name.startswith("DF-") else name)[:16],
        },
        "contents": [],
    }


def _get_or_create_df(
    folder: list[dict[str, Any]], fid: str, cur_path: str, spec: Spec | None
) -> list[dict[str, Any]]:
    """Find (or create) a DF child by ID; returns its contents list."""
    for child in folder:
        if isinstance(child, dict) and child.get("id") == fid and child.get("type") == "file_df":
            contents: list[dict[str, Any]] = child["contents"]
            return contents
    name = spec.dir_name(cur_path, fid) if spec else f"DF-{fid}"
    new_contents: list[dict[str, Any]] = []
    node: dict[str, Any] = {
        "meta": {"name": name},
        "type": "file_df",
        "id": fid,
        "name": {"type": "ascii", "contents": name[:16]},
        "contents": new_contents,
    }
    folder.append(node)
    return new_contents


def _make_ef_node(result: ReadResult) -> dict[str, Any]:
    entry = result.entry
    ftype = result.resolved_type
    node: dict[str, Any] = {
        "meta": {"name": entry.display_name},
        "type": SPEC_TO_SWICC_TYPE.get(ftype, "file_ef_transparent"),
        "id": entry.id,
    }
    sid = result.sid or entry.sid
    if sid:
        node["sid"] = sid.upper()
    if result.is_record_file:
        node["rcrd_size"] = (
            result.rec_len or entry.rcrd_size or len(result.records[0] if result.records else [])
        )
        node["contents"] = [
            {"type": "hex", "contents": rec.hex().upper()} for rec in result.records
        ]
    else:
        node["contents"] = {"type": "hex", "contents": (result.data or b"").hex().upper()}
    return node
