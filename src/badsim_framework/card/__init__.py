"""Reading the files of the physical card: behind the BLE device, over BadSIM ``CARD_XFER``,
or in a PC/SC reader.

This does not involve swICC or swSIM at run time; it is how the contents of a real card
become a swSIM disk JSON.  In the order a dump is made:

* :mod:`badsim_framework.card.swsim_disk` -- swSIM's disk JSON: learning which files a card
  has from one, and writing what was read back as one.
* :mod:`badsim_framework.card.spec` -- the read spec: which files to read, and how.
* :mod:`badsim_framework.card.fcp` -- what SELECT says about a file (FCP / FCI).
* :mod:`badsim_framework.card.access` -- :class:`PhysicalCard`: selecting and reading files.
* :mod:`badsim_framework.card.pcsc` -- the same card read from a PC/SC reader of this machine
  instead of behind the BLE device.

The ``badsim-card-read`` command (:mod:`badsim_framework.cli.card_read`) ties them together.
"""

from badsim_framework.card.access import CLA_GSM, CLA_UICC, PhysicalCard
from badsim_framework.card.errors import CardError
from badsim_framework.card.fcp import FileMeta, decode_fdb, iter_tlv, parse_fcp
from badsim_framework.card.spec import (
    SPEC_VERSION,
    TYPE_CYCLIC,
    TYPE_LINEAR_FIXED,
    TYPE_TRANSPARENT,
    EfSpec,
    ReadResult,
    Spec,
    spec_from_json,
    spec_to_json,
)
from badsim_framework.card.swsim_disk import build_disk_json, learn_from_swsim_data

__all__ = [
    "CLA_GSM",
    "CLA_UICC",
    "SPEC_VERSION",
    "TYPE_CYCLIC",
    "TYPE_LINEAR_FIXED",
    "TYPE_TRANSPARENT",
    "CardError",
    "EfSpec",
    "FileMeta",
    "PhysicalCard",
    "ReadResult",
    "Spec",
    "build_disk_json",
    "decode_fdb",
    "iter_tlv",
    "learn_from_swsim_data",
    "parse_fcp",
    "spec_from_json",
    "spec_to_json",
]
