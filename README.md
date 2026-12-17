# badsim-framework

The PC side of **BadSIM**, a hardware toolkit for security research on the ISO 7816 interface: the
contact interface a device talks to its smart card over. Its targets are the devices that have one,
whatever else they are — phones, tablets and laptops with a SIM slot; cellular routers, hotspots,
modems and IoT modules; POS and payment terminals; ATMs; set-top boxes with a conditional-access
card; smart meters; in-vehicle telematics units; e-passport, eID and access-control readers.

BadSIM is not one device that covers all of that, but several, each with a purpose of its own:

| Form | What it is for | Attack payload | Real card behind it | BLE to the PC | Debug interface |
| --- | --- | :---: | :---: | :---: | :---: |
| SIM interposer | On a target's card interface: between a device and the SIM it already holds | ○ | ○ | ✗ | ✗ |
| BLE SIM card | On a target's card interface: in the SIM slot, as the card | ○ | ○ | ○ | ✗ |
| Development board | Developing the BadSIM firmware: it has the BLE too, and hardware debugging interface | ○ | ○ | ○ | ○ |

○ present, ✗ absent.

The interposer and the BLE SIM card speak ISO 7816 to the target as its card would, and answer from
a PC over Bluetooth LE. This repository is the software on that PC: a console that drives the
hardware and attacks the target through it, and a card dumper that copies a physical SIM.

For use on devices you are authorized to test. Below, the target is *the terminal* — the
specifications' word for the device that reads a card — and what it reads is *the card*.

![BadSIM: the terminal talks ISO 7816 to BadSIM, which badsim-console drives over Bluetooth LE. The real card, where present, answers through BadSIM; swSIM, optional, answers over swICC when connected.](docs/architecture.svg)

| Command | What it is |
| --- | --- |
| `badsim-console` | **The BLE console.** Links to the BadSIM hardware and drives it: device control, every exchange between the terminal and its card on view, and the attacks. Plain output, a TUI and a web GUI. |
| `badsim-card-read` | **The card dumper.** Dumps the files of a physical SIM as a swSIM disk image, through the BadSIM hardware over BLE or through a PC/SC reader. |

[swSIM](https://github.com/tomasz-lisowski/swsim), an all-software SIM card, is optional: connected,
it answers the terminal in place of the real card; absent, the real card answers, and the console
still watches, records and attacks.

## Screenshots

<!-- The images are placeholders. Replace the files in docs/screenshots/ with real captures of the
     same names, or change the paths here. -->

**The TUI** — the controls on the left; the APDU flow with the `FILES` and `PROACTIVE CMDS` panes
and the inspector on the right.

![The TUI](docs/screenshots/tui.png)

**The web GUI** — the same, in a browser.

![The web GUI](docs/screenshots/web.png)

**The attacks** — the proactive command box with its `DECODE` pane, the builder and the `BIP RUN`
panel (`Proactive` tab).

![The attack tooling](docs/screenshots/attack.png)

**The terminal's capabilities** — the `TERMINAL PROFILE` decoded (`Profile` tab).

![The TERMINAL PROFILE](docs/screenshots/terminal-profile.png)

## Features

### Device control

- Link to the device by name or address, or pick it out of a list of those in range; the link is
  remade by itself when it drops.
- Switch the device's mode, set the ATR it presents to the terminal, ping it, and turn its idle
  FETCH loop (`POLL`) on and off — while it runs.

The device has three modes, switched while it runs, deciding who answers the terminal:

| Mode | Who answers the terminal |
| --- | --- |
| `DIRECT` | The real card; the device relays, the console watches |
| `PROXY` | swSIM, always |
| `PROXY` + passthrough | swSIM; a command it rejects goes to the real card |

### Traffic analysis

- **APDU flow** — every exchange, command then answer, with its decode and the path it took.
- **Inspector** — the bytes of the selected exchange, and with pySim installed what the
  specifications read of them: file names and contents, proactive commands, TERMINAL RESPONSEs.
- **`FILES`** — the card's file tree, grown out of the traffic: what was selected, on which
  logical channel, and the reads, writes and searches on each file.
- **`PROACTIVE CMDS`** — the terminal's FETCHes, filed under the proactive command each delivered.
- **`Profile`** — the terminal's `TERMINAL PROFILE` decoded: the proactive commands and events it
  supports, its display, its BIP channels and bearers.
- **Capture** — the session as a Wireshark capture (PCAPNG, GSMTAP SIM): streamed to a file, saved
  on demand, loaded back. Offline, a saved capture is gone through with no device at all.
- Search, follow, counters and an event log.

### Front ends

The same console three ways: plain lines on the standard output, a TUI (`--tui`) and a web GUI
(`--web`) served by the standard library on `http://127.0.0.1:27374`. The TUI and the web GUI share
the controls and start offline. The web GUI has no sign-in: it answers to the local machine alone,
unless `--web-host` is told otherwise.

## Attack capabilities

The attacks rest on one position: the terminal takes BadSIM for its card, and the real card, where
there is one, is still within reach behind it. The terminal believes every answer comes from its
card; the card sees only what the device passes on.

The Card Application Toolkit is how a (U)SIM asks its terminal to act — display this, dial that,
open a channel — with a proactive command the terminal fetches. The hijack, its builder, `BIP RUN`
and the `TERMINAL PROFILE` view speak it, and so need a terminal that takes a (U)SIM; the rest ask
of the terminal only ISO 7816. All of what follows runs without swSIM but the SIM impersonation.

| Capability | What it gives |
| --- | --- |
| [Proactive command hijack](#proactive-command-hijack) | The terminal runs a command its card never sent |
| [Proactive command builder](#proactive-command-builder) | Any of 18 commands, written from a form |
| [`BIP RUN`](#bip-run-data-channels-through-the-terminal) | A data channel opened from the terminal to an address of your choosing |
| [`CARD_XFER`](#card-xfer-raw-apdu-injection) | Any APDU, straight to the real card |
| [SIM impersonation](#sim-impersonation-swsim) | A software SIM answers the terminal in the card's place |
| [ATR override](#atr-override) | The terminal is told what kind of card it has |
| [Terminal fingerprinting](#terminal-fingerprinting) | The terminal's declared attack surface, decoded |
| [Card dumping](#card-dumping-badsim-card-read) | A physical SIM's files, as a swSIM image |

### Proactive command hijack

Make the terminal run a proactive command its card never sent. A command is armed on the device
from the PC; where the real card would tell the terminal it has nothing to say (`9000`), the
device says instead that a command is waiting, answers the terminal's FETCH with the armed one,
and keeps the TERMINAL RESPONSE the terminal sends back. The terminal takes it as a request from
its own card.

- Works in every mode, with or without swSIM: the real card goes on answering everything else.
- The response is read back and decoded — what the terminal did with the command, and what it gave.
- `POLL` keeps an idle terminal fetching, so a command can be delivered at any time.

### Proactive command builder

Write that command from a form instead of its hex: pick a command, fill in its parameters,
generate. The bytes are written from the specifications — command details, device identities, the
text codings (GSM 7-bit default alphabet or UCS2), every length — and read back in a `DECODE` pane
before they are armed.

| Group | Commands |
| --- | --- |
| Screen and keypad | `DISPLAY TEXT`, `SET UP IDLE MODE TEXT`, `PLAY TONE`, `GET INKEY`, `GET INPUT` |
| Modem and network | `RUN AT COMMAND`, `SEND SS`, `SEND USSD`, `SEND SMS`, `SEND DTMF` |
| What the terminal reveals | `PROVIDE LOCAL INFORMATION`: location, IMEI, network measurements, the time… |
| Browser | `LAUNCH BROWSER` |
| Data channels (BIP) | `OPEN CHANNEL`, `CLOSE CHANNEL`, `SEND DATA`, `RECEIVE DATA`, `GET CHANNEL STATUS` |
| Session | `MORE TIME` |

Raw hex is taken as well, for a command the catalog has not.

### `BIP RUN`: data channels through the terminal

Open a data channel from the terminal to an address of your choosing and move data through it, a
click a command: *Connect* (`OPEN CHANNEL` over TCP or UDP, to an IPv4 address and port), *Send*
(`SEND DATA`), *Receive* (`RECEIVE DATA`), *Disconnect* (`CLOSE CHANNEL`). The terminal sets the
channel up on its own network and carries it for the card; none of its applications take part.
Each step is one exchange, listed with the bytes armed and what the terminal answered.

### CARD XFER: raw APDU injection

Send any APDU to the real card from the PC, the terminal bypassed: select and read files it never
asks for, write them, verify a PIN, probe an applet. The card's access conditions are the only
limit. Every injection and the card's answer are logged, and in `DIRECT` mode the injected command
travels the flow, marked as the bridge's.

### SIM impersonation (swSIM)

In `PROXY`, a software SIM answers the terminal in the card's place: a swSIM disk image written by
hand, or the real card's own files as the card dumper dumped them. What swSIM rejects falls
through to the real card, or is refused, as the mode says. With the card's answers being data in
a file, the card side can be whatever a test needs.

### ATR override

Have the device present the terminal an ATR of your choosing: another card class, another set of
protocol parameters. What the terminal then asks, and how its behaviour changes, is on view in the
traffic.

### Terminal fingerprinting

`TERMINAL PROFILE`, decoded, is the attack surface as the terminal reports it: every proactive
command and event it will take, its display, its data channels. `PROACTIVE CMDS` shows what the
real card already asks of it — the commands a hijack can hide among.

### Card dumping (`badsim-card-read`)

Copy a physical SIM's files into a swSIM disk image: `learn` which files a SIM has from swSIM's
own card definition, `read` them off the card, and start swSIM from the result — that card, so far
as its readable files go, in software. Through the BadSIM hardware over BLE, or a PC/SC reader;
`--pin` verifies CHV1 first where the files ask for it.

## Install

Needs Python 3.15+ and [uv](https://docs.astral.sh/uv/). From the repository root:

```sh
uv sync
uv run badsim-console --tui     # the TUI
uv run badsim-console --web     # the web GUI, on http://127.0.0.1:27374
```

Optional:

- **swSIM** — for the `PROXY` modes. Start it against the console's swICC server, which listens on
  `127.0.0.1:37324` by default: `swsim.elf --ip 127.0.0.1 --port 37324 …`.

- **pySim** — names the card's files and decodes their contents and the proactive commands. It is
  not on PyPI, so it is installed from its repository, at the revision the tests read it at:

  ```sh
  uv sync --extra pysim
  uv pip install --no-deps "pySim @ git+https://gitea.osmocom.org/sim-card/pysim.git@eefd288693c4f64a9804105214192306e2fe64fb"
  uv run --extra pysim badsim-console --tui   # a plain `uv sync` takes pySim away again
  ```

- **pyscard** (`uv sync --extra pcsc`) — for `badsim-card-read --reader`, a PC/SC reader.

`badsim-console --help` and `badsim-card-read read --help` list the options. Bluetooth is needed
only to talk to the device: a saved capture, and the tests, run without it.

## References

<!-- Fill in. One entry, one line: Author. *Title*. Venue, year. <link>
     The specifications are the ones the code is written against; the rest is left to fill. -->

### Specifications

- **ETSI TS 102 223** — Card Application Toolkit (CAT): §5.2 the `TERMINAL PROFILE`, §6.6 the
  proactive commands, §8 their data objects (`terminal_profile.py`, `cat_build.py`, `bip.py`).
- **3GPP TS 31.111** — USIM Application Toolkit (USAT), the 3G reading of the same
  (`cat_build.py`).
- **ETSI TS 101 220** — CAT identifiers: the tags of the data objects (`cat_build.py`).
- **3GPP TS 23.038** — Alphabets and language-specific information: the GSM 7-bit default alphabet
  and UCS2 (`cat_build.py`).
- **3GPP TS 24.008** — Core network protocols, stage 3: the dialling, SS and USSD strings
  (`cat_build.py`).
- **3GPP TS 23.040** — Technical realization of the Short Message Service: SMS-SUBMIT
  (`cat_build.py`).
- **3GPP TS 29.002** — Mobile Application Part (MAP): the network access name (`cat_build.py`).
- **GSM 11.11 (3GPP TS 51.011), 3GPP TS 31.102, TS 31.103** — the file trees of a SIM, a USIM and
  an ISIM, as pySim transcribes them (`fileinfo/`).
- **ISO 7816-4, ETSI TS 102 221** — APDUs, status words, FCP templates and file types (`apdu.py`,
  `card/fcp.py`).

### Research and advisories

- [SIMurai: Slicing Through the Complexity of SIM Card Security Research](https://www.usenix.org/conference/usenixsecurity24/presentation/lisowski)
- [CATana: On the Dangers of SIM-Originating AT Commands](https://www.usenix.org/conference/woot26/presentation/lisowski)
- [Profiles as Payloads: Exploiting eSIM Applet Behavior](https://ceur-ws.org/Vol-4198/paper41.pdf)

### Security mitigations

- [SIMcurity project](https://open.liskra.org/project/simcurity/index.html)

### Related projects

- `badsim_hardware` — the BadSIM hardware designs; closed source for now.
- `badsim_firmware` — the BadSIM firmware source, the main controller; closed source for now.
- `badsim_ble_firmware` — the BadSIM firmware source, the BLE controller; closed source for now.
- [swSIM](https://github.com/tomasz-lisowski/swsim) — the all-software SIM card; its `lib/swicc`
  is the swICC protocol this framework is the server side of.
- [pySim](https://gitea.osmocom.org/sim-card/pysim) — osmocom's SIM toolkit (GPL-2.0-or-later),
  whose file tree and decoders are used at run time.
- [Terminal Profile Database](https://terminal-profile.osmocom.org/) — osmocom's public collection
  of the `TERMINAL PROFILE` bytes real terminals send, gathered over SIMtrace.

## Developing

```sh
uv run ruff check .          # lint
uv run ruff format .         # format
uv run mypy                  # strict, on src and tests
uv run pytest                # no hardware needed
uv run --extra pysim pytest  # with pySim in, as under Install
```

CI (`.github/workflows/ci.yml`) runs the same on Linux and Windows. The tests fake everything on
the far side of the program — the BLE link, the device, the card, pySim and swSIM — so none of them
needs hardware. `src/badsim_framework/__init__.py` describes how the package is layered.
