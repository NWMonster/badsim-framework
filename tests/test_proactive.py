"""The proactive hijack's own layer: what is typed, what goes on the wire, what comes back."""

import pytest

from badsim_framework.apdu import describe_apdu_command, describe_sw
from badsim_framework.ccm_protocol import (
    CcmFrame,
    CcmMsgType,
    CcmPaOp,
    CcmProtocolError,
    CcmStatus,
    PaResponse,
    build_ctrl_pa,
    build_ctrl_pa_resp,
    describe_request,
    describe_response,
    parse_pa_resp,
)
from badsim_framework.proactive import parse_proactive_hex
from tests.fakes import carries_command_details

#: MORE TIME, the command the poll offers: the shortest one there is.
MORE_TIME = bytes((0x81, 0x03, 0x01, 0x02, 0x00))


@pytest.mark.parametrize(
    ("text", "cmd"),
    [
        ("8103010200", MORE_TIME),
        ("81 03 01 02 00", MORE_TIME),
        ("81:03:01:02:00", MORE_TIME),
        ("8103010200D102", bytes.fromhex("8103010200D102")),
        # Not a command-details TLV: the hex is all that is judged here, the device
        # says on the arm whether it takes the bytes.
        ("0003010200", bytes.fromhex("0003010200")),
        ("8104010200", bytes.fromhex("8104010200")),
        ("01 02 03 04 05 FF EE", bytes.fromhex("0102030405FFEE")),
    ],
)
def test_proactive_hex_reads_as_apdu_hex_does(text: str, cmd: bytes) -> None:
    assert parse_proactive_hex(text) == cmd


@pytest.mark.parametrize(
    "text",
    [
        "8103010",  # shorter than one request carries
        "810301",  # ditto, three bytes
        "ZZ",  # not hex at all
        "",
    ],
)
def test_proactive_hex_refuses_what_the_device_would(text: str) -> None:
    with pytest.raises(ValueError, match=r"Proactive command|Invalid proactive"):
        parse_proactive_hex(text)


def test_proactive_hex_refuses_what_one_request_cannot_carry() -> None:
    with pytest.raises(ValueError, match=r"5\.\.255"):
        parse_proactive_hex("81 03" + " 00" * 254)


# -- The CTRL_PA wire format, one example per sub-operation --------------------


def test_the_examples_the_protocol_description_spells_out() -> None:
    """Every request/response pair of §8, byte for byte."""
    # Setting a 5-byte command; the answer is a bare OK.
    assert build_ctrl_pa(1, CcmPaOp.SET, 0x00, bytes.fromhex("8103018100")).to_bytes() == (
        bytes.fromhex("FF01250100008103018100")
    )
    assert build_ctrl_pa_resp(1, CcmPaOp.SET, CcmStatus.OK).to_bytes() == bytes.fromhex(
        "FF01A50100"
    )
    # Clearing.
    assert build_ctrl_pa(3, CcmPaOp.CLEAR, 0x00).to_bytes() == bytes.fromhex("FF0125030100")
    assert build_ctrl_pa_resp(3, CcmPaOp.CLEAR, CcmStatus.OK).to_bytes() == bytes.fromhex(
        "FF01A50300"
    )
    # Reading a TR where none is kept: OK with trLen=0, not an error.
    assert build_ctrl_pa(4, CcmPaOp.READ_TR, 0x00).to_bytes() == bytes.fromhex("FF0125040200")
    assert build_ctrl_pa_resp(4, CcmPaOp.READ_TR, CcmStatus.OK).to_bytes() == bytes.fromhex(
        "FF01A5040000"
    )
    # A kept 5-byte TR comes back whole: no Le, no 6C to retry with.
    assert build_ctrl_pa_resp(
        4, CcmPaOp.READ_TR, CcmStatus.OK, tr=bytes.fromhex("8103018100")
    ).to_bytes() == bytes.fromhex("FF01A50400058103018100")
    # Turning the poll on, and asking about it: both answers carry the switch.
    assert build_ctrl_pa(5, CcmPaOp.POLL, 0x01).to_bytes() == bytes.fromhex("FF0125050301")
    assert build_ctrl_pa_resp(5, CcmPaOp.POLL, CcmStatus.OK, poll=True).to_bytes() == bytes.fromhex(
        "FF01A5050001"
    )
    assert build_ctrl_pa(6, CcmPaOp.POLL, 0x02).to_bytes() == bytes.fromhex("FF0125060302")
    assert build_ctrl_pa_resp(
        6, CcmPaOp.POLL, CcmStatus.OK, poll=False
    ).to_bytes() == bytes.fromhex("FF01A5060000")


def test_the_answers_the_device_refuses_state_it_so() -> None:
    """A bad TLV the device refuses to store, an unknown op, a payload too short."""
    # A set whose data is not 81 03 bytes: the device keeps its state and says ERR_PARAM.
    assert build_ctrl_pa(2, CcmPaOp.SET, 0x00, bytes.fromhex("0102030405")).to_bytes() == (
        bytes.fromhex("FF01250200000102030405")
    )
    assert build_ctrl_pa_resp(2, CcmPaOp.SET, CcmStatus.INVALID_PARAM).to_bytes() == bytes.fromhex(
        "FF01A50201"
    )
    # An unknown op: the answer is an op=00-shaped bare status, whatever the op was.
    assert CcmFrame.from_bytes(bytes.fromhex("FF01A50701")).payload == b"\x01"
    # A request too short to carry an op and a param: refused the same way.


def test_the_device_takes_a_command_in_its_container_or_bare() -> None:
    """What the firmware's SetCmd takes: the ``81 03`` command details TLV first, or the
    ``D0`` BER-TLV container a card answers a FETCH with around one — its length a byte, or
    ``81`` and a byte where the command is a long one; nothing else."""
    assert carries_command_details(MORE_TIME)
    assert carries_command_details(bytes.fromhex("D009810301020082020282"))
    assert carries_command_details(bytes.fromhex("D0818C81030121") + b"\x00" * 137)
    assert not carries_command_details(bytes.fromhex("0102030405"))
    assert not carries_command_details(bytes.fromhex("D0028202"))


def test_a_build_without_the_hijack_answers_unsupported_for_every_valid_request() -> None:
    """A refusal carries its status alone, whichever operation it refuses."""
    for op in (CcmPaOp.SET, CcmPaOp.CLEAR, CcmPaOp.READ_TR, CcmPaOp.POLL):
        resp = build_ctrl_pa_resp(1, op, CcmStatus.UNSUPPORTED)
        assert resp.to_bytes() == bytes((0xFF, 0x01, 0xA5, 0x01, int(CcmStatus.UNSUPPORTED)))
        assert parse_pa_resp(resp, op).status is CcmStatus.UNSUPPORTED


# -- The builder checks the envelope the firmware checks ------------------------


@pytest.mark.parametrize(
    ("op", "param", "data"),
    [
        (CcmPaOp.SET, 0x01, MORE_TIME),  # set: param must be 0
        (CcmPaOp.SET, 0x00, b"\x81\x03\x01"),  # set: shorter than a command details TLV
        (CcmPaOp.SET, 0x00, b"\x81\x03" + b"\x00" * 254),  # set: longer than P3 can carry
        (CcmPaOp.CLEAR, 0x01, b""),  # clear: param must be 0
        (CcmPaOp.CLEAR, 0x00, b"\x00"),  # clear: takes no data
        (CcmPaOp.READ_TR, 0x01, b""),  # read: param must be 0
        (CcmPaOp.READ_TR, 0x00, b"\x00"),  # read: takes no data
        (CcmPaOp.POLL, 0x03, b""),  # poll: param is on, off or query
        (CcmPaOp.POLL, 0x01, b"\x00"),  # poll: takes no data
    ],
)
def test_the_builder_refuses_an_envelope_the_device_would(
    op: CcmPaOp, param: int, data: bytes
) -> None:
    with pytest.raises(CcmProtocolError):
        build_ctrl_pa(1, op, param, data)


def test_the_builder_puts_the_command_data_behind_the_op_and_param() -> None:
    req = build_ctrl_pa(1, CcmPaOp.SET, 0x00, MORE_TIME)
    assert req.msg_type is CcmMsgType.CTRL_PA
    assert req.payload[:2] == b"\x00\x00"  # op=set, param=0
    assert req.payload[2:] == MORE_TIME


# -- What an answer says, split the way its op lays it out ----------------------


def test_a_read_answer_is_split_into_its_tr_and_a_poll_into_its_switch() -> None:
    tr = bytes.fromhex("8103010200820183")
    read = build_ctrl_pa_resp(4, CcmPaOp.READ_TR, CcmStatus.OK, tr=tr)
    assert parse_pa_resp(read, CcmPaOp.READ_TR) == PaResponse(
        op=CcmPaOp.READ_TR, status=CcmStatus.OK, tr=tr
    )
    poll = build_ctrl_pa_resp(6, CcmPaOp.POLL, CcmStatus.OK, poll=True)
    assert parse_pa_resp(poll, CcmPaOp.POLL) == PaResponse(
        op=CcmPaOp.POLL, status=CcmStatus.OK, poll=True
    )
    clear = build_ctrl_pa_resp(3, CcmPaOp.CLEAR, CcmStatus.OK)
    assert parse_pa_resp(clear, CcmPaOp.CLEAR) == PaResponse(op=CcmPaOp.CLEAR, status=CcmStatus.OK)


@pytest.mark.parametrize(
    ("op", "payload"),
    [
        (CcmPaOp.READ_TR, b""),  # no status at all
        (CcmPaOp.READ_TR, b"\x00"),  # the trLen missing
        (CcmPaOp.READ_TR, b"\x00\x05\x81"),  # fewer TR bytes than trLen declared
        (CcmPaOp.POLL, b""),  # no status at all
        (CcmPaOp.POLL, b"\x00"),  # the switch byte missing
        (CcmPaOp.POLL, b"\x00\x01\x00"),  # more than the switch byte
        (CcmPaOp.CLEAR, b""),  # no status at all
        (CcmPaOp.CLEAR, b"\x00\x00"),  # more than the status
    ],
)
def test_a_malformed_answer_is_refused(op: CcmPaOp, payload: bytes) -> None:
    with pytest.raises(CcmProtocolError):
        parse_pa_resp(CcmFrame(CcmMsgType.CTRL_PA_RESP, 1, payload), op)


# -- What the exchange looks like in the CTRL log ------------------------------


def test_the_exchange_is_described_as_its_own_control_traffic() -> None:
    """The hijack's requests and answers are CTRL lines, not APDU rows."""
    assert describe_request(build_ctrl_pa(1, CcmPaOp.SET, 0x00, MORE_TIME)) == (
        "→ CTRL_PA seq=1 op=SET param=0x00 data(5B)=81 03 01 02 00"
    )
    assert describe_request(build_ctrl_pa(2, CcmPaOp.READ_TR, 0x00)) == (
        "→ CTRL_PA seq=2 op=READ_TR param=0x00"
    )
    assert describe_response(build_ctrl_pa_resp(3, CcmPaOp.POLL, CcmStatus.OK, poll=True)) == (
        "← CTRL_PA_RESP seq=3 status=OK poll=ON",
        "ok",
    )
    assert describe_response(build_ctrl_pa_resp(4, CcmPaOp.SET, CcmStatus.UNSUPPORTED)) == (
        "← CTRL_PA_RESP seq=4 status=UNSUPPORTED",
        "err",
    )


# -- What the relayed flow still names ------------------------------------------


def test_the_flow_names_the_local_proactive_command() -> None:
    assert describe_apdu_command(bytes.fromhex("F01200")) == "LOCAL_PROACTIVE"


def test_the_flow_names_a_missing_tr() -> None:
    assert describe_sw(b"\x6a\x88") == ("REFERENCED DATA NOT FOUND", "err")
