"""What the specifications say about the card's files: what a file is called, and what its
content means.

pySim is the one source of it.  It is read once, while the front ends come up — importing it
takes a moment — and published whole by :func:`install`.  Until then, and for a file no
specification names, :func:`lookup` and :func:`read` give what is empty, and the views show a
file by its id and its content as bytes: nothing is parsed without pySim.

* :func:`lookup` -- a file's path to the name and the description the specifications give it.
* :func:`read` -- a file the traffic found, its last known content read by its specification.
* :func:`start_loading`, :func:`load_now`, :func:`on_ready` -- reading pySim, and hearing of it.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field

from badsim_framework.fileinfo.content import EMPTY, ERROR, FileReading, HasContent, Reading
from badsim_framework.fileinfo.content import read as _read
from badsim_framework.fileinfo.knowledge import (
    ADF,
    BER_TLV,
    CYCLIC,
    DF,
    LINEAR_FIXED,
    MF,
    TRANS_REC,
    TRANSPARENT,
    Knowledge,
    SpecDir,
    SpecFile,
    from_pysim,
    named_aid,
)
from badsim_framework.fileinfo.shape import DIM, Field

logger = logging.getLogger(__name__)

#: The file ids that stand for a place rather than a file (TS 102 221 §11.1.1).
_FID_MF = 0x3F00
_FID_ADF = 0x7FFF

#: How a file's kind is written out, for a view to say it.
KIND_TEXT = {
    MF: "master file",
    DF: "dedicated file",
    ADF: "application",
    TRANSPARENT: "transparent file",
    LINEAR_FIXED: "linear fixed file",
    CYCLIC: "cyclic file",
    TRANS_REC: "transparent file of records",
    BER_TLV: "BER-TLV file",
}


@dataclass(frozen=True, slots=True)
class FileInfo:
    """What the specifications say about a file: nothing, where they say nothing."""

    name: str = ""  # as the specifications write it: EF.IMSI, DF.GSM, ADF.USIM
    desc: str = ""  # what it holds, in a few words
    kind: str = "unknown"  # a directory's kind (mf, df, adf), a file's layout, or unknown
    source: str = "none"  # path: known by where it sits; aid: an application, by its AID
    spec: SpecFile | None = None  # the specification's file, where it has one


@dataclass
class _State:
    knowledge: Knowledge | None = None
    loading: bool = False
    listeners: list[Callable[[], None]] = field(default_factory=list)


#: Read without the lock once a knowledge base is in place: it is published whole, or not at all.
_state = _State()
_lock = threading.Lock()


def lookup(path: tuple[int | bytes, ...]) -> FileInfo:
    """What the specifications call the file at ``path``, and what it holds.

    A file is known by where it sits: the same id is EF.IMSI under DF.GSM and EF.IST under
    ADF.ISIM.  An application is known by its AID.
    """
    knowledge = _state.knowledge
    if knowledge is None or not path:
        return FileInfo()
    root, rest = path[0], list(path[1:])
    if isinstance(root, bytes):
        adf = knowledge.app_for(root)
        if adf is None:
            # An application pySim names without giving its files: the application is said,
            # and a file under it is not.
            named = named_aid(root)
            return FileInfo(named[0], named[1], ADF, "aid") if named and not rest else FileInfo()
        if not rest:
            return FileInfo(adf.name, adf.desc, adf.kind, "path")
        node: SpecDir | SpecFile = adf
        while rest and rest[0] == _FID_ADF:
            rest.pop(0)  # the path names the application it starts from itself
    else:
        if root != _FID_MF:
            rest.insert(0, root)  # nothing selected the MF first: the ids still sit under it
        node = knowledge.mf
    for step in rest:
        if not isinstance(step, int) or not isinstance(node, SpecDir):
            return FileInfo()
        child = node.children.get(step)
        if child is None:
            return FileInfo()
        node = child
    if isinstance(node, SpecDir):
        return FileInfo(node.name, node.desc, node.kind, "path")
    return FileInfo(node.name, node.desc, node.kind, "path", node)


def read(entry: HasContent) -> FileReading:
    """``entry``'s last known content, read by its specification: empty where there is nothing
    to read — pySim not in, a directory, a file no specification names, one read another way
    than its specification lays it out."""
    spec = lookup(entry.path).spec
    if spec is None or entry.structure == "df":
        return FileReading()
    return _read(spec, entry)


def ready() -> bool:
    """Whether the specifications are in."""
    return _state.knowledge is not None


def on_ready(callback: Callable[[], None]) -> None:
    """Call ``callback`` once the specifications are in — from another thread, or at once where
    they already are."""
    with _lock:
        if _state.knowledge is None:
            _state.listeners.append(callback)
            return
    callback()


def start_loading() -> None:
    """Read pySim on a thread of its own, while a front end comes up.  Asked for once, however
    often it is called; a front end hears of the outcome through :func:`on_ready`."""
    with _lock:
        if _state.loading or _state.knowledge is not None:
            return
        _state.loading = True
    threading.Thread(target=load_now, name="badsim-fileinfo", daemon=True).start()


def load_now() -> bool:
    """Read pySim where it is installed, here and now; True once the specifications are in.

    pySim not installed is a quiet matter — one line says so — and pySim failing is logged a
    little louder: either way the card's files stay by their ids, their content undecoded.
    """
    try:
        knowledge = from_pysim()
    except ModuleNotFoundError as exc:
        logger.info("pySim is not installed (%s): the card's files stay by their ids", exc)
        return False
    except Exception as exc:
        logger.warning(
            "pySim's file tree could not be read (%s: %s): the card's files stay by their ids",
            type(exc).__name__,
            exc,
        )
        return False
    install(knowledge)
    return True


def install(knowledge: Knowledge) -> None:
    """Put a knowledge base in place — the loader's way, and a test's — whole, then tell the
    listeners.  A listener that fails is logged and skipped: a broken front end cannot take the
    loading down."""
    with _lock:
        _state.knowledge = knowledge
        listeners, _state.listeners = _state.listeners, []
    for listener in listeners:
        try:
            listener()
        except Exception as exc:
            logger.warning(
                "a front end was not told of the specifications (%s: %s)",
                type(exc).__name__,
                exc,
            )


__all__ = [
    "ADF",
    "BER_TLV",
    "CYCLIC",
    "DF",
    "DIM",
    "EMPTY",
    "ERROR",
    "KIND_TEXT",
    "LINEAR_FIXED",
    "MF",
    "TRANSPARENT",
    "TRANS_REC",
    "Field",
    "FileInfo",
    "FileReading",
    "HasContent",
    "Knowledge",
    "Reading",
    "SpecDir",
    "SpecFile",
    "from_pysim",
    "install",
    "load_now",
    "lookup",
    "on_ready",
    "read",
    "ready",
]
