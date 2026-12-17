"""The card's files as the specifications define them: what each is called, and how its content
is laid out.

pySim transcribes GSM 11.11, 3GPP TS 31.102 and 31.103 and ETSI TS 102 221 into classes, one per
file, each carrying a decoder.  :func:`from_pysim` builds their tree once — the tree pySim-trace
reads a capture against — and copies it into the plain records below; from then on pySim is
wanted for nothing but the decoders left in them.  No card is talked to here, so nothing is
probed: every add-on pySim's profile knows is taken, a superset of what any one card holds.

pySim is imported only inside :func:`from_pysim`.  The rest of the package, the bridge included,
runs without it.
"""

from __future__ import annotations

import contextlib
import importlib.abc
import importlib.machinery
import io
import sys
import types
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any, NamedTuple

#: The kinds a directory has.
MF = "mf"
DF = "df"
ADF = "adf"

#: How a file's content is laid out, as its specification says.
TRANSPARENT = "transparent"  # one run of bytes
LINEAR_FIXED = "linear-fixed"  # records of one length, read one at a time
CYCLIC = "cyclic"  # linear fixed, where a write puts the newest record first
TRANS_REC = "trans-rec"  # a transparent file of fixed-length records
BER_TLV = "ber-tlv"  # a transparent file of BER-TLV objects

#: The kinds whose content is records.
RECORD_KINDS = frozenset({LINEAR_FIXED, CYCLIC})

#: Applications pySim defines only where its heavier eUICC and GlobalPlatform modules are, or
#: not at all: the AID its specification gives it, its name, and what it is.
KNOWN_AIDS: tuple[tuple[bytes, str, str], ...] = (
    (bytes.fromhex("a000000087100b"), "ADF.USIM-non-IMSI", "USIM of a non-IMSI subscription"),
    (bytes.fromhex("a000000087100a"), "ADF.HPSIM", "HPSIM application"),
    (bytes.fromhex("a0000005591010ffffffff8900000100"), "ADF.ISD-R", "eUICC profile management"),
    (bytes.fromhex("a0000005591010ffffffff8900000200"), "ADF.ECASD", "eUICC certificate issuer"),
    (bytes.fromhex("a000000003000000"), "ADF.ISD", "Issuer security domain"),
    (bytes.fromhex("a00000015141434c00"), "ADF.ARA-M", "Access rule application"),
)


@dataclass(frozen=True, slots=True)
class SpecFile:
    """A file the specifications define: its name, and how its content is laid out."""

    fid: int
    name: str
    desc: str
    kind: str  # one of the content kinds above
    size: tuple[int | None, int | None] = (None, None)  # its least and its usual bytes
    record_length: tuple[int | None, int | None] = (None, None)  # a record's, in a record file
    decoder: Any = None  # pySim's file object: its decode_hex and decode_record_hex are called


@dataclass(frozen=True, slots=True)
class SpecDir:
    """A directory the specifications define: the files it holds, by their ids."""

    fid: int | None  # none for an application, which is selected by its AID
    name: str
    desc: str
    kind: str  # mf, df or adf
    children: dict[int, SpecFile | SpecDir] = field(default_factory=dict)


def aid_matches(aid: bytes, known: bytes) -> bool:
    """Whether the AID a select sent names the application ``known`` names.  TS 102 221 §11.1.1
    lets the select carry an application's whole AID or only its start, so either way round is
    a match."""
    return bool(aid) and (aid.startswith(known) or known.startswith(aid))


def named_aid(aid: bytes) -> tuple[str, str] | None:
    """The name and the description of an application of :data:`KNOWN_AIDS`, or None."""
    for known, name, desc in KNOWN_AIDS:
        if aid_matches(aid, known):
            return name, desc
    return None


@dataclass(frozen=True, slots=True)
class Knowledge:
    """The specifications' whole file tree, built once and only read."""

    mf: SpecDir
    apps: dict[bytes, SpecDir]  # an application's AID as its specification writes it, → its files

    def app_for(self, aid: bytes) -> SpecDir | None:
        """The application an AID names, where pySim defines its files; None otherwise."""
        # The longest AID is asked first: where one known AID starts another, the longer is meant.
        for known, adf in sorted(self.apps.items(), key=lambda item: -len(item[0])):
            if aid_matches(aid, known):
                return adf
        return None


class _Classes(NamedTuple):
    """pySim's file classes, as far as reading its tree takes: imported once, passed down."""

    adf: Any
    df: Any
    ef: Any
    cyclic: Any
    ber_tlv: Any
    trans_rec: Any
    transparent: Any


class _RefusesReadline(importlib.abc.MetaPathFinder):
    """A finder asked before all the others, which refuses ``readline``: the import ends
    there, and never comes to the one pyreadline3 lays beside itself in site-packages."""

    def find_spec(
        self,
        fullname: str,
        path: Sequence[str] | None,
        target: types.ModuleType | None = None,
    ) -> importlib.machinery.ModuleSpec | None:
        if fullname == "readline":
            raise ModuleNotFoundError(
                f"No module named {fullname!r}: kept out while pySim is read", name=fullname
            )
        return None


@contextlib.contextmanager
def _readline_kept_out() -> Iterator[None]:
    """Have pySim read on Windows with no ``readline`` brought in, and nothing said on the
    console of it.

    pySim is built on cmd2, which there reads the readline pyreadline3 lays beside it: its
    import takes the console's input mode for its own line editing.  A front end has set the
    console up by then -- the reading goes on on a thread of its own -- and its mouse and
    escape keys are gone with the mode.  cmd2 works without readline, and goes without it
    here; what it says of that on stderr, which would land on the TUI's screen, is not said.
    Elsewhere readline is the interpreter's own, which leaves the console alone until a line
    is read with it: there it is read as usual.
    """
    if sys.platform != "win32":
        yield
        return
    finder = _RefusesReadline()
    sys.meta_path.insert(0, finder)
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            yield
    finally:
        sys.meta_path.remove(finder)


def from_pysim() -> Knowledge:
    """The tree pySim defines: the UICC's files, its USIM and ISIM applications, and the add-ons
    of its profile (SIM, GSM-R and RUIM)."""
    with _readline_kept_out():
        from pySim.filesystem import (
            BerTlvEF,
            CardADF,
            CardDF,
            CardEF,
            CardMF,
            CyclicEF,
            TransparentEF,
            TransRecEF,
        )
        from pySim.ts_31_102 import CardApplicationUSIM
        from pySim.ts_31_103 import CardApplicationISIM
        from pySim.ts_102_221 import CardProfileUICC

    classes = _Classes(CardADF, CardDF, CardEF, CyclicEF, BerTlvEF, TransRecEF, TransparentEF)
    profile = CardProfileUICC()
    profile.add_application(CardApplicationUSIM())
    profile.add_application(CardApplicationISIM())
    mf = CardMF(profile=profile)
    # As pySim's own runtime assembles it: the add-ons' files first, then the profile's.  A file
    # an add-on repeats of another's is left as it was defined first.
    for addon in profile.addons:
        for spec_file in addon().files_in_mf:
            with contextlib.suppress(ValueError):
                mf.add_file(spec_file)
    for spec_file in profile.files_in_mf:
        mf.add_file(spec_file)
    apps: dict[bytes, SpecDir] = {}
    for application in profile.applications:
        mf.add_application_df(application.adf)
        apps[bytes.fromhex(application.adf.aid)] = _dir(application.adf, ADF, classes)
    return Knowledge(mf=_dir(mf, MF, classes), apps=apps)


def _fid(fid: Any) -> int | None:
    """pySim's file identifier, four lower-case hex digits, as the number it is."""
    return int(str(fid), 16) if fid else None


def _size(value: Any) -> tuple[int | None, int | None]:
    """pySim's (least, usual) pair; None stays None."""
    if isinstance(value, (int, str)):
        return (int(value), int(value))
    least, usual = value if value else (None, None)
    return (int(least) if least is not None else None, int(usual) if usual is not None else None)


def _dir(directory: Any, kind: str, classes: _Classes) -> SpecDir:
    """A directory of pySim's tree: its children by their ids, each as the record it is."""
    children: dict[int, SpecFile | SpecDir] = {}
    for child in directory.children.values():
        fid = _fid(child.fid)
        if fid is None:
            continue  # an application's, hung off its directory: not selected by a file id
        if isinstance(child, classes.df):
            sub_kind = ADF if isinstance(child, classes.adf) else DF
            children[fid] = _dir(child, sub_kind, classes)
        elif isinstance(child, classes.ef):
            children[fid] = _file(child, classes)
    return SpecDir(
        fid=_fid(directory.fid),
        name=directory.name or "",
        desc=directory.desc or "",
        kind=kind,
        children=children,
    )


def _file(spec_file: Any, classes: _Classes) -> SpecFile:
    """An elementary file of pySim's tree, with its lengths and the decoder it carries."""
    if isinstance(spec_file, classes.trans_rec):
        kind = TRANS_REC
        size, record = _size(spec_file.size), _size(spec_file.rec_len)
    elif isinstance(spec_file, classes.ber_tlv):
        kind, size, record = BER_TLV, _size(spec_file.size), (None, None)
    elif isinstance(spec_file, classes.transparent):
        kind, size, record = TRANSPARENT, _size(spec_file.size), (None, None)
    elif isinstance(spec_file, classes.cyclic):
        kind, size, record = CYCLIC, (None, None), _size(spec_file.rec_len)
    else:
        kind, size, record = LINEAR_FIXED, (None, None), _size(spec_file.rec_len)
    fid = _fid(spec_file.fid) or 0
    return SpecFile(
        fid=fid,
        name=spec_file.name or f"EF.{fid:04X}",
        desc=spec_file.desc or "",
        kind=kind,
        size=size,
        record_length=record,
        decoder=spec_file,
    )
