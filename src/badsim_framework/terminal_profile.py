"""ETSI TS 102 223 TERMINAL PROFILE bitmap decoder.

``TERMINAL PROFILE`` (``INS = 0x10``, non-local ``CLA``) carries a variable-length bitmap
from the terminal to the (U)SIM declaring which Card Application Toolkit / USAT capabilities
are supported.  Bits follow ETSI numbering within each byte: ``b1`` is the least
significant bit (``0x01``) and ``b8`` is the most significant bit (``0x80``).

The byte table is ETSI TS 102 223 V18.2.0 §5.2 (3GPP TS 31.111 has the same one), worded as
it is there: the titles and descriptions are copied verbatim from ``terminal_profile.rb``
(Copyright 2012-2026 Kevin Redon, GPL-3.0), which transcribes that table for the terminal
profile database.  What the table leaves blank is this module's own: a byte it leaves untitled
keeps a title of ours, and bits it leaves undescribed are RFU.

Keeping the byte tables and decoder here gives both the TUI and the web inspector the exact
same breakdown of supported features, numeric capability fields, set RFU/extension bits, and
the classes the terminal says it supports.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

#: Instruction byte of TERMINAL PROFILE (ETSI TS 102 221 §11.2.1 / GSM 11.14 §5.1).
_INS_TERMINAL_PROFILE = 0x10

#: CLA reserved for the BadSIM local maintenance commands (never a TERMINAL PROFILE).
_CLA_LOCAL_MAINT = 0xF0


def is_terminal_profile(cmd_hdr: bytes) -> bool:
    """Whether ``cmd_hdr`` is a TERMINAL PROFILE command (``INS = 0x10``, non-local CLA)."""
    return (
        len(cmd_hdr) >= 2 and cmd_hdr[0] != _CLA_LOCAL_MAINT and cmd_hdr[1] == _INS_TERMINAL_PROFILE
    )


@dataclass(slots=True, frozen=True)
class ProfileItem:
    """One active capability or decoded numeric parameter inside a TERMINAL PROFILE byte."""

    bits: str
    name: str
    value: int | None = None
    hex_value: bool = False
    rfu: bool = False

    @property
    def formatted_value(self) -> str | None:
        """Human-readable representation of ``value``, or ``None`` for boolean capability flags."""
        if self.value is None:
            return None
        return f"0x{self.value:02X}" if self.hex_value else str(self.value)


@dataclass(slots=True, frozen=True)
class ProfileByte:
    """One non-empty byte of a TERMINAL PROFILE payload (1-based byte index per spec)."""

    byte_num: int
    raw: int
    category: str
    items: tuple[ProfileItem, ...]

    @property
    def rfu_mask(self) -> int:
        """Bitmask (bit 0 = ``b1`` .. bit 7 = ``b8``) of set bits marked as RFU/deprecated."""
        mask = 0
        for item in self.items:
            if not item.rfu:
                continue
            if "-" in item.bits:
                lo_str, hi_str = item.bits.split("-", 1)
                for bit in range(int(lo_str[1:]), int(hi_str[1:]) + 1):
                    if self.raw & (1 << (bit - 1)):
                        mask |= 1 << (bit - 1)
            else:
                bit = int(item.bits[1:])
                mask |= 1 << (bit - 1)
        return mask


class ClassSupport(StrEnum):
    """How far a terminal says it supports a Card Application Toolkit class.  The value is the
    word shown for it."""

    YES = "yes"
    PARTIAL = "partial"
    NO = "no"


@dataclass(slots=True, frozen=True)
class ProfileClass:
    """One Card Application Toolkit class (``"a"`` … ``"am"``) and how far the terminal
    supports it."""

    name: str
    support: ClassSupport


@dataclass(slots=True, frozen=True)
class ProfileHighlight:
    """One concise summary chip derived from a decoded TERMINAL PROFILE."""

    label: str
    value: str
    tone: str = "cyan"


@dataclass(slots=True, frozen=True)
class TerminalProfile:
    """Decoded TERMINAL PROFILE bitmap per ETSI TS 102 223 V18.2.0 §5.2.

    ``classes`` says of every class how far the bitmap supports it; there is nothing to say
    of a profile that carries no data at all.
    """

    length: int
    bytes: tuple[ProfileByte, ...]
    classes: tuple[ProfileClass, ...] = ()

    @property
    def feature_count(self) -> int:
        """Number of supported non-RFU capability entries decoded from the bitmap."""
        return sum(1 for entry in self.bytes for item in entry.items if not item.rfu)

    @property
    def rfu_count(self) -> int:
        """Number of set RFU, deprecated, or unknown-extension bits decoded from the bitmap."""
        return sum(1 for entry in self.bytes for item in entry.items if item.rfu)


@dataclass(slots=True, frozen=True)
class _BitSpec:
    """A single boolean capability flag at 1-based bit position ``bit`` (1..8)."""

    bit: int
    name: str
    rfu: bool = False


@dataclass(slots=True, frozen=True)
class _FieldSpec:
    """A multi-bit numeric/reserved field spanning ``low_bit..high_bit`` (1-based, inclusive)."""

    low_bit: int
    high_bit: int
    name: str
    rfu: bool = False
    hex_value: bool = False
    rfu_value: int | None = None


@dataclass(slots=True, frozen=True)
class _ByteSpec:
    """Specification of one TERMINAL PROFILE byte (category + full ``b1..b8`` field layout)."""

    category: str
    fields: tuple[_BitSpec | _FieldSpec, ...]


def _rfu_bits(low_bit: int, high_bit: int, name: str = "RFU") -> tuple[_BitSpec, ...]:
    """Build per-bit RFU descriptors for ``low_bit..high_bit`` inclusive."""
    return tuple(_BitSpec(bit, name, rfu=True) for bit in range(low_bit, high_bit + 1))


#: Bytes 1..39 per ETSI TS 102 223 V18.2.0 §5.2, titled and worded as ``terminal_profile.rb``
#: transcribes the table (its own spelling kept, "(for class …)" and all).  The table leaves
#: Bytes 22, 23 and 30..39 untitled: the titles those carry here are this module's own.
_BYTE_SPECS: tuple[_ByteSpec, ...] = (
    # Byte 1: Download
    _ByteSpec(
        "Download",
        (
            _BitSpec(1, "Profile download"),
            _BitSpec(2, "3GPP: SMS-PP data download"),
            _BitSpec(3, "3GPP: Cell Broadcast data download"),
            _BitSpec(4, "Menu selection"),
            _BitSpec(5, "3GPP: SMS-PP data download"),
            _BitSpec(6, "Timer expiration"),
            _BitSpec(7, "3GPP: USSD string data object support in Call Control by USIM"),
            _BitSpec(8, "Call Control by NAA"),
        ),
    ),
    # Byte 2: Other
    _ByteSpec(
        "Other",
        (
            _BitSpec(1, "Command result"),
            _BitSpec(2, "Call Control by NAA"),
            _BitSpec(3, "Call Control by NAA"),
            _BitSpec(4, "MO short message control support"),
            _BitSpec(5, "Call Control by NAA"),
            _BitSpec(6, "UCS2 Entry supported"),
            _BitSpec(7, "UCS2 Display supported"),
            _BitSpec(8, "Display Text"),
        ),
    ),
    # Byte 3: Proactive UICC
    _ByteSpec(
        "Proactive UICC",
        (
            _BitSpec(1, "DISPLAY TEXT"),
            _BitSpec(2, "GET INKEY"),
            _BitSpec(3, "GET INPUT"),
            _BitSpec(4, "MORE TIME"),
            _BitSpec(5, "PLAY TONE"),
            _BitSpec(6, "POLL INTERVAL"),
            _BitSpec(7, "POLLING OFF"),
            _BitSpec(8, "REFRESH"),
        ),
    ),
    # Byte 4: Proactive UICC
    _ByteSpec(
        "Proactive UICC",
        (
            _BitSpec(1, "SELECT ITEM"),
            _BitSpec(2, "3GPP: SEND SHORT MESSAGE with 3GPP-SMS-TPDU"),
            _BitSpec(3, "3GPP: SEND SS"),
            _BitSpec(4, "3GPP: SEND USSD"),
            _BitSpec(5, "SET UP CALL"),
            _BitSpec(6, "SET UP MENU"),
            _BitSpec(7, "PROVIDE LOCAL INFORMATION (MCC, MNC, LAC, Cell ID & IMEI)"),
            _BitSpec(8, "PROVIDE LOCAL INFORMATION (NMR)"),
        ),
    ),
    # Byte 5: Event driven information
    _ByteSpec(
        "Event driven information",
        (
            _BitSpec(1, "Proactive UICC: SET UP EVENT LIST"),
            _BitSpec(2, "MT call"),
            _BitSpec(3, "Call connected"),
            _BitSpec(4, "Call disconnected"),
            _BitSpec(5, "Location status"),
            _BitSpec(6, "User activity"),
            _BitSpec(7, "Idle screen available"),
            _BitSpec(8, "Card reader status"),
        ),
    ),
    # Byte 6: Event driven information extensions (for class a)
    _ByteSpec(
        "Event driven information extensions (for class a)",
        (
            _BitSpec(1, "Language selection"),
            _BitSpec(2, "Browser Termination"),
            _BitSpec(3, "Data available"),
            _BitSpec(4, "Channel status"),
            _BitSpec(5, "Access Technology Change"),
            _BitSpec(6, "Display parameters changed"),
            _BitSpec(7, "Local Connection"),
            _BitSpec(8, "Network Search Mode Change"),
        ),
    ),
    # Byte 7: Multiple card proactive commands (for class a) (Proactive UICC)
    _ByteSpec(
        "Multiple card proactive commands (for class a) (Proactive UICC)",
        (
            _BitSpec(1, "POWER ON CARD"),
            _BitSpec(2, "POWER OFF CARD"),
            _BitSpec(3, "PERFORM CARD APDU"),
            _BitSpec(4, "GET READER STATUS (Card reader status)"),
            _BitSpec(5, "GET READER STATUS (Card reader identifier)"),
            *_rfu_bits(6, 8),
        ),
    ),
    # Byte 8: Proactive UICC
    _ByteSpec(
        "Proactive UICC",
        (
            _BitSpec(1, "TIMER MANAGEMENT (start, stop)"),
            _BitSpec(2, "TIMER MANAGEMENT (get current value)"),
            _BitSpec(3, "PROVIDE LOCAL INFORMATION (date, time and time zone)"),
            _BitSpec(4, "GET INKEY"),
            _BitSpec(5, "SET UP IDLE MODE TEXT"),
            _BitSpec(6, "RUN AT COMMAND"),
            _BitSpec(7, "SETUP CALL"),
            _BitSpec(8, "Call Control by NAA"),
        ),
    ),
    # Byte 9: Proactive UICC
    _ByteSpec(
        "Proactive UICC",
        (
            _BitSpec(1, "DISPLAY TEXT"),
            _BitSpec(2, "SEND DTMF command"),
            _BitSpec(3, "PROVIDE LOCAL INFORMATION (NMR)"),
            _BitSpec(4, "PROVIDE LOCAL INFORMATION (language)"),
            _BitSpec(5, "3GPP: PROVIDE LOCAL INFORMATION, Timing Advance"),
            _BitSpec(6, "LANGUAGE NOTIFICATION"),
            _BitSpec(7, "LAUNCH BROWSER"),
            _BitSpec(8, "PROVIDE LOCAL INFORMATION (Access Technology)"),
        ),
    ),
    # Byte 10: Soft keys support (for class d)
    _ByteSpec(
        "Soft keys support (for class d)",
        (
            _BitSpec(1, "Soft keys support for SELECT ITEM"),
            _BitSpec(2, "Soft keys support for SET UP MENU"),
            *_rfu_bits(3, 8),
        ),
    ),
    # Byte 11: Soft keys information
    _ByteSpec(
        "Soft keys information",
        (
            _FieldSpec(
                1,
                8,
                "Maximum number of soft keys available",
                rfu_value=0xFF,
            ),
        ),
    ),
    # Byte 12: Bearer Independent protocol proactive commands (for class e) (Proactive UICC)
    _ByteSpec(
        "Bearer Independent protocol proactive commands (for class e) (Proactive UICC)",
        (
            _BitSpec(1, "OPEN CHANNEL"),
            _BitSpec(2, "CLOSE CHANNEL"),
            _BitSpec(3, "RECEIVE DATA"),
            _BitSpec(4, "SEND DATA"),
            _BitSpec(5, "GET CHANNEL STATUS"),
            _BitSpec(6, "SERVICE SEARCH"),
            _BitSpec(7, "GET SERVICE INFORMATION"),
            _BitSpec(8, "DECLARE SERVICE"),
        ),
    ),
    # Byte 13: Bearer Independent protocol proactive commands (for class e)
    _ByteSpec(
        "Bearer Independent protocol proactive commands (for class e)",
        (
            _BitSpec(1, "CSD"),
            _BitSpec(2, "GPRS"),
            _BitSpec(3, "Bluetooth"),
            _BitSpec(4, "IrDA"),
            _BitSpec(5, "RS232"),
            _FieldSpec(6, 8, "Number of channels supported by terminal"),
        ),
    ),
    # Byte 14: Screen height
    _ByteSpec(
        "Screen height",
        (
            _FieldSpec(1, 5, "Number of characters supported down the terminal display"),
            _BitSpec(6, "No display capability"),
            _BitSpec(7, "No keypad available"),
            _BitSpec(8, "Screen Sizing Parameters supported"),
        ),
    ),
    # Byte 15: Screen width
    _ByteSpec(
        "Screen width",
        (
            _FieldSpec(1, 7, "Number of characters supported across the terminal display"),
            _BitSpec(8, "Variable size fonts"),
        ),
    ),
    # Byte 16: Screen effects
    _ByteSpec(
        "Screen effects",
        (
            _BitSpec(1, "Display can be resized"),
            _BitSpec(2, "Text Wrapping supported"),
            _BitSpec(3, "Text Scrolling supported"),
            _BitSpec(4, "Text Attributes supported"),
            _BitSpec(5, "RFU", rfu=True),
            _FieldSpec(6, 8, "Width reduction when in a menu"),
        ),
    ),
    # Byte 17: Bearer independent protocol supported transport interface/bearers (for class e)
    _ByteSpec(
        "Bearer independent protocol supported transport interface/bearers (for class e)",
        (
            _BitSpec(1, "TCP, UICC in client mode, remote connection"),
            _BitSpec(2, "UDP, UICC in client mode, remote connection"),
            _BitSpec(3, "TCP, UICC in server mode"),
            _BitSpec(
                4,
                "TCP, UICC in client mode, local connection (i.e. class k is supported)",
            ),
            _BitSpec(
                5,
                "UDP, UICC in client mode, local connection (i.e. class k is supported)",
            ),
            _BitSpec(6, "Direct communication channel (i.e. class k is supported)"),
            _BitSpec(7, "3GPP: E-UTRAN"),
            _BitSpec(8, "3GPP: HSDPA"),
        ),
    ),
    # Byte 18: Proactive UICC
    _ByteSpec(
        "Proactive UICC",
        (
            _BitSpec(1, "DISPLAY TEXT (Variable Time out)"),
            _BitSpec(
                2,
                "GET INKEY (help is supported while waiting for immediate response or variable "
                "timeout)",
            ),
            _BitSpec(3, "USB (Bearer Independent protocol supported bearers, class e)"),
            _BitSpec(4, "GET INKEY (Variable Timeout)"),
            _BitSpec(5, "PROVIDE LOCAL INFORMATION (ESN)"),
            _BitSpec(6, "Call control on GPRS"),
            _BitSpec(7, "PROVIDE LOCAL INFORMATION (IMEISV)"),
            _BitSpec(8, "PROVIDE LOCAL INFORMATION (Search Mode change)"),
        ),
    ),
    # Byte 19: reserved for TIA/EIA-136-270 facilities
    _ByteSpec(
        "reserved for TIA/EIA-136-270 facilities",
        (
            _FieldSpec(1, 4, "Protocol Version support"),
            *_rfu_bits(5, 8),
        ),
    ),
    # Byte 20: reserved for 3GPP2 C.S0035-B CCAT
    # The table describes none of its bits (the byte is another standard's): the one field
    # here is this module's own, as before.
    _ByteSpec(
        "reserved for 3GPP2 C.S0035-B CCAT",
        (_FieldSpec(1, 8, "Reserved for 3GPP2 CCAT", hex_value=True),),
    ),
    # Byte 21: Extended Launch Browser Capability (for class ac)
    _ByteSpec(
        "Extended Launch Browser Capability (for class ac)",
        (
            _BitSpec(1, "WML"),
            _BitSpec(2, "XHTML"),
            _BitSpec(3, "HTML"),
            _BitSpec(4, "CHTML"),
            *_rfu_bits(5, 8),
        ),
    ),
    # Byte 22: untitled in the table — Proactive UICC / Multimedia
    _ByteSpec(
        "Proactive UICC / Multimedia",
        (
            _BitSpec(1, "3GPP: Support of UTRAN PS with extended parameters"),
            _BitSpec(
                2,
                "Proactive UICC: PROVIDE LOCAL INFORMATION (battery state), "
                "(i.e. class g is supported)",
            ),
            _BitSpec(3, "Proactive UICC: PLAY TONE (Melody tones and Themed tones supported)"),
            _BitSpec(4, "Multi-media Calls in SET UP CALL (if class h supported)"),
            _BitSpec(5, "3GPP: Toolkit-initiated GBA"),
            _BitSpec(6, "Proactive UICC: RETRIEVE MULTIMEDIA MESSAGE (if class j is supported)"),
            _BitSpec(7, "Proactive UICC: SUBMIT MULTIMEDIA MESSAGE (if class j is supported)"),
            _BitSpec(8, "Proactive UICC: DISPLAY MULTIMEDIA MESSAGE (if class j is supported)"),
        ),
    ),
    # Byte 23: untitled in the table — Proactive UICC / Frames & Location
    _ByteSpec(
        "Proactive UICC / Frames & Location",
        (
            _BitSpec(1, "Proactive UICC: SET FRAMES (i.e. class i is supported)"),
            _BitSpec(2, "Proactive UICC: GET FRAMES STATUS (i.e. class i is supported)"),
            _BitSpec(3, "MMS notification download (if class j is supported)"),
            _BitSpec(4, "Alpha Identifier in REFRESH command supported by terminal"),
            _BitSpec(5, "3GPP: Geographical Location Reporting (if class n is supported)"),
            _BitSpec(6, "Proactive UICC: PROVIDE LOCAL INFORMATION (MEID)"),
            _BitSpec(7, "Proactive UICC: PROVIDE LOCAL INFORMATION (NMR(UTRAN/E-UTRAN))"),
            _BitSpec(8, "3GPP: USSD Data download and application mode"),
        ),
    ),
    # Byte 24: (for class i)
    _ByteSpec(
        "(for class i)",
        (
            _FieldSpec(
                1,
                4,
                "Maximum number of frames supported (including frames created in existing frames)",
            ),
            *_rfu_bits(5, 8),
        ),
    ),
    # Byte 25: Event driven information extensions
    _ByteSpec(
        "Event driven information extensions",
        (
            _BitSpec(1, "Event: Browsing status"),
            _BitSpec(2, "Event: MMS Transfer status (if class j is supported)"),
            _BitSpec(3, "Event: Frame Information changed (i.e. class i is supported)"),
            _BitSpec(4, "3GPP: Event: I-WLAN Access status (if class e is supported)"),
            _BitSpec(5, "3GPP: Event Network Rejection"),
            _BitSpec(6, "Event: HCI connectivity event (i.e. class m is supported)"),
            _BitSpec(7, "3GPP: E-UTRAN support in Event Network Rejection)"),
            _BitSpec(
                8,
                "Multiple access technologies supported in Event Access Technology Change and "
                "PROVIDE LOCAL INFORMATION",
            ),
        ),
    ),
    # Byte 26: Event driven information extensions
    _ByteSpec(
        "Event driven information extensions",
        (
            _BitSpec(1, "Event : CSG Cell Selection (if class q is supported"),
            _BitSpec(2, "Event: Contactless state request (if class r is supported)"),
            _BitSpec(
                3,
                "Multiple access technologies supported in Event Access Technology Change and "
                "PROVIDE LOCAL INFORMATION",
            ),
            *_rfu_bits(4, 8),
        ),
    ),
    # Byte 27: Event driven information extensions
    _ByteSpec(
        "Event driven information extensions",
        _rfu_bits(1, 8),
    ),
    # Byte 28: Text attributes
    _ByteSpec(
        "Text attributes",
        (
            _BitSpec(1, "Alignment left supported by Terminal"),
            _BitSpec(2, "Alignment centre supported by Terminal"),
            _BitSpec(3, "Alignment right supported by Terminal"),
            _BitSpec(4, "Font size normal supported by Terminal"),
            _BitSpec(5, "Font size large supported by Terminal"),
            _BitSpec(6, "Font size small supported by Terminal"),
            *_rfu_bits(7, 8),
        ),
    ),
    # Byte 29: Text attributes
    _ByteSpec(
        "Text attributes",
        (
            _BitSpec(1, "Style normal supported by Terminal"),
            _BitSpec(2, "Style bold supported by Terminal"),
            _BitSpec(3, "Style italic supported by Terminal"),
            _BitSpec(4, "Style underlined supported by Terminal"),
            _BitSpec(5, "Style strikethrough supported by Terminal"),
            _BitSpec(6, "Style text foreground colour supported by Terminal"),
            _BitSpec(7, "Style text background colour supported by Terminal"),
            _BitSpec(8, "RFU", rfu=True),
        ),
    ),
    # Byte 30: untitled in the table — Proactive UICC / I-WLAN & Location
    _ByteSpec(
        "Proactive UICC / I-WLAN & Location",
        (
            _BitSpec(1, "3GPP: I-WLAN bearer support (if class e is supported)"),
            _BitSpec(
                2,
                "3GPP: Proactive UICC: PROVIDE LOCAL INFORMATION "
                "(WSID of the current I-WLAN connection)",
            ),
            _BitSpec(3, "TERMINAL APPLICATIONS (i.e. class k is supported)"),
            _BitSpec(4, "3GPP: Steering of Roaming REFRESH support"),
            _BitSpec(5, "Proactive UICC: ACTIVATE (i.e. class l is supported)"),
            _BitSpec(
                6,
                "3GPP: Proactive UICC: GEOGRAPHICAL LOCATION REQUEST (if class n is supported)",
            ),
            _BitSpec(
                7,
                "Proactive UICC: PROVIDE LOCAL INFORMATION (Broadcast Network Information) "
                "(i.e. class o is supported)",
            ),
            _BitSpec(8, "3GPP: Steering of Roaming for I-WLAN REFRESH support"),
        ),
    ),
    # Byte 31: untitled in the table — Contactless / IMS / CAT over modem
    _ByteSpec(
        "Contactless / IMS / CAT over modem",
        (
            _BitSpec(1, "Proactive UICC: Contactless State Changed (if class r is supported)"),
            _BitSpec(2, "3GPP: Support of CSG cell discovery (if class q is supported)"),
            _BitSpec(
                3,
                "Confirmation parameters supported for OPEN CHANNEL in Terminal Server Mode",
            ),
            _BitSpec(4, "3GPP: Communication Control for IMS"),
            _BitSpec(5, "Support of CAT over the modem interface (if class s is supported)"),
            _BitSpec(
                6,
                "3GPP Support for Incoming IMS Data event (if classes e and t are supported)",
            ),
            _BitSpec(
                7,
                "3GPP Support for IMS Registration event (if classes e and t are supported)",
            ),
            _BitSpec(
                8,
                "Proactive UICC: Profile Container, Envelope Container, COMMAND CONTAINER and "
                "ENCAPSULATED SESSION CONTROL (if class u is supported)",
            ),
        ),
    ),
    # Byte 32: untitled in the table — IMS / H(e)NB / Server mode / eCAT
    _ByteSpec(
        "IMS / H(e)NB / Server mode / eCAT",
        (
            _BitSpec(1, "Support of IMS as a bearer for BIP"),
            _BitSpec(2, "Support of PROVIDE LOCALINFORMATION, H(e)NB IP address"),
            _BitSpec(3, "Support of PROVIDE LOCAL INFORMATION, H(e)NB surrounding macrocells"),
            _BitSpec(
                4,
                "Launch parameters supported for OPEN CHANNEL in Terminal Server Mode",
            ),
            _BitSpec(
                5,
                "Direct communication channel supported for OPEN CHANNEL in Terminal Server Mode",
            ),
            _BitSpec(
                6,
                "Proactive UICC: Security for Profile Container, Envelope Container, "
                "COMMAND CONTAINER and ENCAPSULATED SESSION CONTROL "
                # The table's own text, backslashes included: the script holds this one in a
                # single-quoted string, where \" stays \".
                '(if classes \\"u\\" and \\"x\\" are supported)',
            ),
            _BitSpec(7, "CAT service list for eCAT client"),
            _BitSpec(8, "Support of refresh enforcement policy"),
        ),
    ),
    # Byte 33: untitled in the table — DNS / ProSe / WLAN / Poll negotiation
    _ByteSpec(
        "DNS / ProSe / WLAN / Poll negotiation",
        (
            _BitSpec(
                1,
                "Support of DNS server address request for OPEN CHANNEL related to packet data "
                'service bearer (if classes "e" and "aa" are supported)',
            ),
            _BitSpec(
                2,
                "Support of Network Access Name reuse indication for CLOSE CHANNEL related to "
                'packet data service bearer (if classes "e" and "z" are supported)',
            ),
            _BitSpec(3, 'Event: Poll Interval Negotiation (i.e. class "ad" is supported)'),
            _BitSpec(4, "ProSe usage information reporting"),
            _BitSpec(
                5,
                "Proactive UICC: PROVIDE LOCAL INFORMATION (Supported Radio Access Technologies)",
            ),
            _BitSpec(6, "Event: WLAN Access status"),
            _BitSpec(7, "WLAN bearer support"),
            _BitSpec(
                8,
                "Proactive UICC: PROVIDE LOCAL INFORMATION "
                "(WLAN identifier of the current WLAN connection)",
            ),
        ),
    ),
    # Byte 34: untitled in the table — URI / IMS call / eUICC / E-UTRAN
    _ByteSpec(
        "URI / IMS call / eUICC / E-UTRAN",
        (
            _BitSpec(1, "URI support for SEND SHORT MESSAGE"),
            _BitSpec(2, "IMS URI supported for SET UP CALL"),
            _BitSpec(
                3,
                'Media Type "Voice" supported for SET UP CALL and Call Control by USIM',
            ),
            _BitSpec(
                4,
                'Media Type "Video" supported for SET UP CALL and Call Control by USIM',
            ),
            _BitSpec(
                5,
                "Proactive UICC: PROVIDE LOCAL INFORMATION (E-UTRAN Timing Advance Information)",
            ),
            _BitSpec(6, 'REFRESH with "eUICC Profile State Change" mode'),
            _BitSpec(7, "Extended Rejection Cause Code in Event: Network Rejection for E-UTRAN"),
            _BitSpec(8, "Deprecated, bit = 0", rfu=True),
        ),
    ),
    # Byte 35: untitled in the table — Data connection / REFRESH / LSI
    _ByteSpec(
        "Data connection / REFRESH / LSI",
        (
            _BitSpec(1, "Proactive UICC: GET INPUT (Variable Time out)"),
            _BitSpec(2, "Data Connection Status Change Event support – PDP Connection"),
            _BitSpec(3, "Data Connection Status Change Event support – PDN Connection"),
            _BitSpec(4, 'REFRESH with "Application Update" mode (i.e. class "af" is supported)'),
            _BitSpec(
                5,
                'Proactive UICC: LSI COMMAND with "Proactive Session Request" '
                '(i.e. class "al" is supported)',
            ),
            _BitSpec(
                6,
                'Proactive UICC: LSI COMMAND with "UICC Platform Reset" '
                '(i.e. class "am" is supported)',
            ),
            *_rfu_bits(7, 8),
        ),
    ),
    # Byte 36: untitled in the table — 5G / NG-RAN / Slice / NIDD
    _ByteSpec(
        "5G / NG-RAN / Slice / NIDD",
        (
            _BitSpec(1, "Data Connection Status Change Event support – PDU Connection"),
            _BitSpec(2, "Event: Network Rejection for NG-RAN"),
            _BitSpec(
                3,
                'Non-IP Data Delivery support (if class "e" and class "ai" are supported)',
            ),
            _BitSpec(4, "Support of PROVIDE LOCAL INFORMATION, Slice(s) information"),
            _BitSpec(5, 'REFRESH "Steering of Roaming" SOR-CMCI parameter support'),
            _BitSpec(6, "Event: Network Rejection for Satellite NG-RAN"),
            _BitSpec(7, 'Support of CAG feature (if class "ag" is supported)'),
            _BitSpec(8, 'Event: Slices Status Change (if class "ah" is supported)'),
        ),
    ),
    # Byte 37: untitled in the table — 5G / Slice / Chaining / ProSe
    _ByteSpec(
        "5G / Slice / Chaining / ProSe",
        (
            _BitSpec(1, "Support of PROVIDE LOCAL INFORMATION, Rejected Slice(s) Information"),
            _BitSpec(
                2,
                "upport of Extended information for PLI (Location Information), "
                "Event: Location Status, Event: Network Rejection",
            ),
            _BitSpec(3, "Support of chaining of PLI/Envelope commands"),
            _BitSpec(
                4,
                '5G ProSe usage information reporting (used only if class "e" is supported)',
            ),
            *_rfu_bits(5, 8, "RFU (reserved for 3GPP)"),
        ),
    ),
    # Byte 38: untitled in the table — Reserved for 3GPP
    _ByteSpec(
        "Reserved for 3GPP",
        _rfu_bits(1, 8, "RFU (reserved for 3GPP)"),
    ),
    # Byte 39: untitled in the table — NG-RAN Satellite Timing Advance
    _ByteSpec(
        "NG-RAN Satellite Timing Advance",
        (
            _BitSpec(
                1,
                "Proactive UICC: PROVIDE LOCAL INFORMATION "
                "(NG-RAN/Satellite NG-RAN Timing Advance Information)",
            ),
            *_rfu_bits(2, 8, "RFU (reserved for 3GPP)"),
        ),
    ),
)


def _decode_byte(byte_num: int, raw: int) -> ProfileByte | None:
    """Decode one byte (1-based ``byte_num``); return ``None`` if no bits are set."""
    if raw == 0:
        return None

    items: list[ProfileItem] = []
    if byte_num <= len(_BYTE_SPECS):
        spec = _BYTE_SPECS[byte_num - 1]
        category = spec.category
        for field in spec.fields:
            if isinstance(field, _BitSpec):
                if raw & (1 << (field.bit - 1)):
                    items.append(ProfileItem(bits=f"b{field.bit}", name=field.name, rfu=field.rfu))
            else:
                width = field.high_bit - field.low_bit + 1
                mask = (1 << width) - 1
                value = (raw >> (field.low_bit - 1)) & mask
                if value == 0:
                    continue
                bits = f"b{field.low_bit}-b{field.high_bit}"
                if field.rfu_value is not None and value == field.rfu_value:
                    items.append(
                        ProfileItem(
                            bits=bits,
                            name=f"{field.name} (RFU)",
                            value=value,
                            hex_value=True,
                            rfu=True,
                        )
                    )
                else:
                    items.append(
                        ProfileItem(
                            bits=bits,
                            name=field.name,
                            value=value,
                            hex_value=field.hex_value,
                            rfu=field.rfu,
                        )
                    )
    else:
        category = f"Extension (beyond Byte {len(_BYTE_SPECS)})"
        for bit in range(1, 9):
            if raw & (1 << (bit - 1)):
                items.append(ProfileItem(bits=f"b{bit}", name="Unknown bit", rfu=True))

    if not items:
        return None
    return ProfileByte(byte_num=byte_num, raw=raw, category=category, items=tuple(items))


#: The classes the terminal profile speaks of, by letter, and the bits that say a class is
#: supported: those whose description names the class — "(i.e. class "k" is supported)" as much
#: as "(if class "n" is supported)", a terminal setting the one claiming the class as much as
#: one setting the other — and those of the bytes headed "(for class …)".  ``"b"`` and ``"c"``
#: are the two bytes the table reserves for TIA/EIA-136 and for 3GPP2 CCAT without naming a
#: class.  Each entry is the class, its bits as ``(byte, first bit, last bit)``, and whether it
#: is one group of facilities that can be only partly supported; the others are supported as
#: soon as any of their bits is set.
_CLASS_SPECS: tuple[tuple[str, tuple[tuple[int, int, int], ...], bool], ...] = (
    ("a", ((7, 1, 5),), True),
    ("b", ((19, 1, 4),), False),
    ("c", ((20, 1, 8),), False),
    ("d", ((10, 1, 2),), True),
    (
        "e",
        (
            (12, 1, 8),
            (13, 1, 8),
            (17, 1, 8),
            (25, 4, 4),
            (30, 1, 1),
            (31, 6, 7),
            (33, 1, 2),
            (36, 3, 3),
        ),
        False,
    ),
    ("g", ((22, 2, 2),), False),
    ("h", ((22, 4, 4),), False),
    ("i", ((23, 1, 2), (24, 1, 4), (25, 3, 3)), False),
    ("j", ((22, 6, 8), (23, 3, 3), (25, 2, 2)), False),
    ("k", ((17, 4, 6), (30, 3, 3)), False),
    ("l", ((30, 5, 5),), False),
    ("m", ((25, 6, 6),), False),
    ("n", ((23, 5, 5), (30, 6, 6)), False),
    ("o", ((30, 7, 7),), False),
    ("q", ((26, 1, 1), (31, 2, 2)), False),
    ("r", ((26, 2, 2), (31, 1, 1)), False),
    ("s", ((31, 5, 5),), False),
    ("t", ((31, 6, 7),), False),
    ("u", ((31, 8, 8), (32, 6, 6)), False),
    ("x", ((32, 6, 6),), False),
    ("z", ((33, 2, 2),), False),
    ("aa", ((33, 1, 1),), False),
    ("ac", ((21, 1, 4),), True),
    ("ad", ((33, 3, 3),), False),
    ("af", ((35, 4, 4),), False),
    ("ag", ((36, 7, 7),), False),
    ("ah", ((36, 8, 8),), False),
    ("ai", ((36, 3, 3),), False),
    ("al", ((35, 5, 5),), False),
    ("am", ((35, 6, 6),), False),
)


def _classify(data: bytes) -> tuple[ProfileClass, ...]:
    """Say of every class how far the bitmap supports it; nothing is said of no bitmap."""
    if not data:
        return ()

    classes: list[ProfileClass] = []
    for name, ranges, can_be_partial in _CLASS_SPECS:
        bits = [(byte, bit) for byte, first, last in ranges for bit in range(first, last + 1)]
        set_bits = sum(
            1 for byte, bit in bits if byte <= len(data) and data[byte - 1] & (1 << (bit - 1))
        )
        if not set_bits:
            support = ClassSupport.NO
        elif can_be_partial and set_bits < len(bits):
            support = ClassSupport.PARTIAL
        else:
            support = ClassSupport.YES
        classes.append(ProfileClass(name, support))
    return tuple(classes)


def decode_terminal_profile(data: bytes) -> TerminalProfile:
    """Decode a TERMINAL PROFILE bitmap into active per-byte capabilities."""
    entries = tuple(
        decoded
        for byte_num, raw in enumerate(data, start=1)
        if (decoded := _decode_byte(byte_num, raw)) is not None
    )
    return TerminalProfile(length=len(data), bytes=entries, classes=_classify(data))


def _bits(ranges: tuple[tuple[int, int, int], ...]) -> frozenset[tuple[int, int]]:
    """The ``(byte, bit)`` pairs that ``(byte, first bit, last bit)`` ranges cover."""
    return frozenset((byte, bit) for byte, first, last in ranges for bit in range(first, last + 1))


#: (byte, first bit, last bit) of the bits that announce a proactive command, and of those that
#: announce an event download.  The table's wording does not tag them — the commands of Bytes 3
#: and 4 come bare, and so do the events of Bytes 5 and 6 — so they are told by where they are.
_PROACTIVE_BITS = _bits(
    (
        (3, 1, 8),
        (4, 1, 8),
        (5, 1, 1),
        (7, 1, 5),
        (8, 1, 6),
        (9, 1, 8),
        (12, 1, 8),
        (18, 1, 2),
        (18, 4, 5),
        (18, 7, 8),
        (22, 2, 3),
        (22, 6, 8),
        (23, 1, 2),
        (23, 6, 7),
        (30, 2, 2),
        (30, 5, 7),
        (31, 1, 1),
        (31, 8, 8),
        (32, 2, 3),
        (33, 5, 5),
        (33, 8, 8),
        (34, 5, 5),
        (35, 1, 1),
        (35, 5, 6),
        (36, 4, 4),
        (37, 1, 1),
        (39, 1, 1),
    )
)
_EVENT_BITS = _bits(
    (
        (5, 2, 8),
        (6, 1, 8),
        (25, 1, 7),
        (26, 1, 2),
        (31, 6, 7),
        (33, 3, 3),
        (33, 6, 6),
        (35, 2, 3),
        (36, 1, 2),
        (36, 6, 6),
        (36, 8, 8),
    )
)

#: Compact bearer labels extracted from BIP / transport capability bytes.
_BEARER_BITS: tuple[tuple[int, int, str], ...] = (
    (13, 1, "CSD"),
    (13, 2, "GPRS"),
    (13, 3, "BT"),
    (13, 4, "IrDA"),
    (13, 5, "RS232"),
    (17, 1, "TCP"),
    (17, 2, "UDP"),
    (17, 7, "E-UTRAN"),
    (17, 8, "HSDPA"),
    (18, 3, "USB"),
    (30, 1, "I-WLAN"),
    (32, 1, "IMS"),
    (33, 7, "WLAN"),
)


def _announces(entry: ProfileByte, bits: frozenset[tuple[int, int]]) -> int:
    """How many of a byte's set single-bit capabilities are among ``bits``."""
    return sum(
        1
        for item in entry.items
        if not item.rfu and "-" not in item.bits and (entry.byte_num, int(item.bits[1:])) in bits
    )


def summarize_terminal_profile(profile: TerminalProfile) -> tuple[ProfileHighlight, ...]:
    """Build concise capability highlights (proactive count, events, display, BIP, 5G/IMS)."""
    if not profile.bytes:
        return ()

    by_num = {entry.byte_num: entry for entry in profile.bytes}
    highlights: list[ProfileHighlight] = []

    # 1. Proactive STK commands & Event count
    proactive_cmds = sum(_announces(entry, _PROACTIVE_BITS) for entry in profile.bytes)
    if proactive_cmds:
        highlights.append(ProfileHighlight("Proactive", f"{proactive_cmds} cmds", "green"))

    events = sum(_announces(entry, _EVENT_BITS) for entry in profile.bytes)
    if events:
        highlights.append(ProfileHighlight("Events", str(events), "cyan"))

    # 2. Display / UI geometry (Bytes 14 & 15)
    b14 = by_num.get(14)
    b15 = by_num.get(15)
    rows = (b14.raw & 0x1F) if b14 is not None else 0
    cols = (b15.raw & 0x7F) if b15 is not None else 0
    disp_parts: list[str] = []
    if rows and cols:
        disp_parts.append(f"{rows}x{cols}")
    elif rows:
        disp_parts.append(f"{rows} rows")
    elif cols:
        disp_parts.append(f"{cols} cols")
    if b15 is not None and (b15.raw & 0x80):
        disp_parts.append("VarFont")
    if b14 is not None and (b14.raw & 0x20):
        disp_parts.append("NoDisplay")
    if b14 is not None and (b14.raw & 0x40):
        disp_parts.append("NoKeypad")
    if disp_parts:
        highlights.append(ProfileHighlight("Display", " · ".join(disp_parts), "cyan"))

    # 3. BIP channels & bearers (Bytes 13, 17, 18, 30, 32, 33)
    b13 = by_num.get(13)
    channels = ((b13.raw >> 5) & 0x07) if b13 is not None else 0
    bearers: list[str] = []
    for byte_num, bit, label in _BEARER_BITS:
        entry = by_num.get(byte_num)
        if entry is not None and (entry.raw & (1 << (bit - 1))):
            bearers.append(label)
    if channels or bearers:
        bip_parts: list[str] = []
        if channels:
            bip_parts.append(f"{channels}ch")
        if bearers:
            shown = bearers[:4]
            text = "/".join(shown)
            if len(bearers) > 4:
                text += f"+{len(bearers) - 4}"
            bip_parts.append(text)
        highlights.append(ProfileHighlight("BIP", " · ".join(bip_parts), "magenta"))

    # 4. Modern tech tags: 5G/NG-RAN, eUICC, IMS, Contactless
    tech: list[str] = []
    if any(
        (entry := by_num.get(n)) is not None and any(not item.rfu for item in entry.items)
        for n in (36, 37, 39)
    ):
        tech.append("5G/NG-RAN")
    if (b34 := by_num.get(34)) is not None and (b34.raw & 0x20):
        tech.append("eUICC")
    if ((b31 := by_num.get(31)) is not None and (b31.raw & 0x68)) or (
        (b32 := by_num.get(32)) is not None and (b32.raw & 0x01)
    ):
        tech.append("IMS")
    if ((b26 := by_num.get(26)) is not None and (b26.raw & 0x02)) or (
        b31 is not None and (b31.raw & 0x01)
    ):
        tech.append("Contactless")
    if tech:
        highlights.append(ProfileHighlight("Tech", " · ".join(tech), "yellow"))

    return tuple(highlights)


def terminal_profile_to_json(profile: TerminalProfile) -> dict[str, Any]:
    """Serialize a decoded :class:`TerminalProfile` for the web GUI's inspector."""
    encoded_bytes: list[dict[str, Any]] = []
    for entry in profile.bytes:
        encoded_items: list[dict[str, Any]] = []
        for item in entry.items:
            encoded: dict[str, Any] = {"bits": item.bits, "name": item.name}
            if item.formatted_value is not None:
                encoded["value"] = item.formatted_value
            if item.rfu:
                encoded["rfu"] = True
            encoded_items.append(encoded)
        encoded_bytes.append(
            {
                "byte": entry.byte_num,
                "hex": f"{entry.raw:02X}",
                "category": entry.category,
                "items": encoded_items,
            }
        )
    return {
        "length": profile.length,
        "feature_count": profile.feature_count,
        "rfu_count": profile.rfu_count,
        "bytes": encoded_bytes,
        "classes": [
            {"name": profile_class.name, "support": profile_class.support.value}
            for profile_class in profile.classes
        ],
    }
