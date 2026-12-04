# capstat

Quick triage from packet captures — a growing suite of single-file CLIs that read pcaps and emit human-readable diagnoses of what went wrong.

> **Beta.** capstat is pre-1.0. Tags, flags and output format can change between
> releases. Treat a verdict as a lead to confirm in Wireshark, not as proof.

## Suite

| Tool | Domain | Status |
|---|---|---|
| [`voip-triage.py`](voip-triage.py) | VoIP / RTP / SIP | First citizen |
| [`tcp-triage.py`](tcp-triage.py) | TCP transport | Second citizen |
| [`dns-triage.py`](dns-triage.py) | DNS resolution | Third citizen |

More tools are planned.

## Reading the output

Every row ends in a verdict: `GOOD`, or a comma-separated list of tags. A tag
that starts with `UNKNOWN(` or is `AUDIO-UNCHECKED(` means the tool could not
tell, not that something is wrong. The footer is computed from the rows:

```
=== 4 call(s): 1 GOOD, 2 with findings (1 with GAP or LOSS findings, 1 PAUSE only), 1 can't tell (UNKNOWN or AUDIO-UNCHECKED only) ===
```

The VoIP headline splits the calls with findings: those with a `GAP`,
`GAP?`, `PACKET-LOSS` or `LOSS-BURST` tag need investigating; those whose
only finding is a `PAUSE` are sender silence to judge.

A row is only counted GOOD when every check ran and passed. When the run lost
data the row can't be tied to (a capture cut mid-packet, packets no tool could
parse), the footer drops the word GOOD and lists each loss on stdout:

```
=== INCOMPLETE run, 1 flow(s): 1 with no problem in the data read, 0 with findings, 0 can't tell ===
  INCOMPLETE: cut.pcap: capture is cut short (truncated last packet); only the packets before the cut are analysed
```

Under an INCOMPLETE footer the tag tally lists those rows as
`no problem in data read`, not GOOD. Always read stderr as well: it reports
packets set aside that the footer may not mention (see Known limits).

Exit status is 0
when the analysis completed, whatever the verdicts, and non-zero when it could
not run (no tshark, unreadable pcap).

## voip-triage.py

Ingests one or more pcaps and emits per-call diagnoses:

- `ONE-WAY` — one direction silent / no audio
- `DEAD-CALL` — both directions silent
- `EARLY-MEDIA-STUCK` — ringback/announcement only, never bridged to media
- `PACKET-LOSS(X%)` — RTP sequence gaps > 1 % on any SSRC of the call
- `LOSS-BURST(Xms)` — one run of consecutive missing sequence numbers on any
  SSRC missed 200 ms of audio or more: an audible dropout, even when the
  call's overall loss is under 1 % (a 4 s burst in a 7-minute call is
  0.95 %). The audio a run missed is its missing packets times the packet
  time where it happened: the RTP timestamp step between the two packets
  right after the run, else the two right before it, else the stream's most
  common step, over the clock rate. At a packet-time switch the timestamps
  across the run pick whichever of the two fits. That step is never the
  measure, so
  silence before a new talkspurt or a packet-time change (30 ms to 20 ms)
  doesn't shorten or lengthen it. The `brst` column shows the largest burst
  on every row, flagged or not
- `LOSS-BURST?(Xms)` — the same with no known clock rate: the run is measured
  from arrival times instead, so treat the figure as an estimate
- `HIGH-JITTER(mean=…,max=…)` — RFC 3550 interarrival jitter, mean > 20 ms
- capstat reports every silence of 500 ms or more between two consecutive
  packets arriving in one direction. It does not decide whether a silence
  was allowed; it says what kind it looks like, and a human judges it:
  - `GAP(Xms)` — the RTP timestamp did not move with the wall clock across
    the silence, or packets were lost across it. A timestamp the sender
    re-anchored (stepped back, or more than 3 s ahead of arrival) resets
    jitter tracking but never hides a gap; nor does a source restart
  - `PAUSE(Xms)` — the sequence advanced by one and the timestamp moved
    forward with the wall clock: the sender went quiet (silence
    suppression, a starved or stalled sender). Not GOOD: a finding to judge
  - `PAUSE(Xms,unexpected)` — the same, where the call's SDP offers no
    silence suppression (no `CN` payload, no `a=silenceSupp:on` and no Opus
    `usedtx=1` in `a=fmtp`), so the
    sender should not have gone quiet
  - `GAP?(Xms)` — no known clock rate, so a gap can't be told from a pause
- `UNKNOWN(jitter:clock-rate)` — a dynamic payload type with no SDP `a=rtpmap`
  in the capture, so jitter can't be computed
- `ROBOTIC-RISK` — jitter + loss combination that triggers PLC concealment
- `LOW-VOLUME(side)` — speech detected but RMS < -40 dB on a direction
- `SHORT-CALL` — duration < 5 s (likely failed connect / drop)
- `PREMATURE-END(Xs)` — one direction stopped > 5 s before the other (drop)
- `GW-LATENCY(Xms)` — (LAN + WAN pcaps) gateway transit > 50 ms, the mean of
  both directions with the clock offset between the captures cancelled
- `GW-LOSS(out=N,in=N)` — (LAN + WAN pcaps) packets that entered the gateway
  and never left it, per direction, counted only where both captures overlap
- `UNKNOWN(gw:<reason>)` — (LAN + WAN pcaps) the gateway checks could not run:
  `no-in-match` / `no-out-match` (that direction's SSRC is not in the other
  capture, e.g. an SBC rewrote it), `no-…-overlap` (fewer than 20 shared
  packets), `negative-transit` (clocks drifted)
- `UNKNOWN(stun-turn-port)` — the media runs on a STUN/TURN port (3478 or
  5349) and STUN packets share its 5-tuple: WebRTC media multiplexed with
  STUN, or relayed through TURN, which may not be a SIP call. The other tags
  describe that flow only. Plain SIP-negotiated RTP on those ports, with no
  STUN, is analysed as any other call
- `NO-AUDIO` — neither direction carried RTP for the call
- `IMBALANCE(X%)` — one direction sent at least 25 % fewer packets than the other
- `AUDIO-UNCHECKED(reason)` — the audio was not analysed, so the silence-based
  checks (`ONE-WAY` by silence, `DEAD-CALL`, `EARLY-MEDIA-STUCK`, `LOW-VOLUME`)
  did not run. Reasons: `no-sox`, `disabled` (`--no-audio`), a codec name
  (only G.711 μ-law and A-law are decoded), `encrypted` (tshark decoded SRTP
  from the SDP), `encrypted?` (payload bytes look like ciphertext),
  `no-payload`, `extract-failed` (tshark failed or matched nothing; the
  packet verdict still prints), `sox-failed`, `stats-failed`, `too-short`,
  `codec-change` (one direction switched payload type mid-call, ignoring
  comfort noise and DTMF, so no single decoder fits it).
  A call with this tag is not "GOOD": it is "nothing found in what was checked".

With two pcaps (LAN + WAN of the same flows), cross-pcap diagnostics activate via SSRC + sequence joins.

Calls where both directions have fewer than `--min-packets` (default 1000, about
20 s) are skipped, and the summary says how many. Short or failed calls hide
there, and `SHORT-CALL` can only fire with `--min-packets 250` or lower: use
`--min-packets 50` when you are looking for drops.

### What voip-triage can and cannot see

- RTP is found by tshark's RTP heuristic on any UDP port. SIP is not read and
  SDP only for `a=rtpmap` (below), so SIP over TCP or TLS changes nothing else, and a burst of non-RTP UDP
  can occasionally look like a stream (`--min-packets` filters most of these).
- Loss and jitter are computed from per-packet fields: extended (wrap-aware)
  sequence numbers, duplicates counted apart from loss, a jump of more than
  3000 treated as a source restart, and RFC 3550 jitter with wrap-safe 32-bit
  timestamps and the payload type's clock rate (static table, or SDP).
  Only packets timed by the stream's main clock enter jitter: RFC 4733
  telephone-events (DTMF) and payload types with another or no known clock
  rate are left out, though they still count for loss.
- IPv4 and IPv6. Tunnelled RTP (IP-in-IP, GRE) is read by its inner header,
  and audio is extracted from the same inner endpoints and SSRCs the packet
  metrics use, so a tunnel whose outer addresses match a native call never
  feeds that call's WAV.
- Dynamic payload types (96-127) take codec and clock rate only from the SDP
  media section that announced the stream's own address and port (`c=` plus
  `m=`). RTP on an address and port no SDP in the capture announced gets no
  mapping and reads `UNKNOWN(jitter:clock-rate)`. SDP must be readable in the
  capture: SIP over UDP or unencrypted TCP, not TLS.
- LAN+WAN: every SSRC in each direction is matched to its copy in the other
  capture by SSRC, far endpoint and direction, so loss on a short replacement
  stream counts and a call that uses one SSRC both ways still pairs correctly.
  Each SSRC needs real overlap of its own (20 shared packets, or half of a
  shorter stream); otherwise the row says `UNKNOWN(gw:<side>-ssrc-no-overlap:N)`.
- Thresholds (1 % loss, 200 ms loss burst, 20 ms mean jitter, 500 ms gap,
  -40 dB, 5 s) are
  rules of thumb, not standards.
- `GW-LATENCY` is offset-cancelled, so the two captures need not share a clock,
  but it assumes the gateway delay is about the same both ways and the clocks
  don't drift during the call. The per-direction split is never printed: it
  would need synchronised clocks.
- A truncated capture (cut mid-packet) is analysed up to the cut, and the
  footer says INCOMPLETE.
- Call audio: every run writes into a fresh private directory (mode 0700):
  under the system temp dir by default, or a new `run-<time>-<random>`
  subdirectory of `--outdir`, so a reused `--outdir` never loses earlier
  files. In `-d` batch mode each group writes into its own `gNN_<label>`
  folder and call numbers run across the whole run, so `phone.pcap` and
  `phone.pcapng` never overwrite each other. Non-GOOD calls' WAVs are kept
  for listening; delete them when done. `--no-audio` writes no audio at all.
- Large captures: with audio on, each call re-reads the whole capture twice.
  On a big file, slice to the calls you care about first
  (`tshark -r big.pcap -Y 'ip.addr==10.1.2.3' -w slice.pcap`) or use `--no-audio`.

### Quickstart (voip)

```bash
./voip-triage.py lan.pcap                       # single capture
./voip-triage.py lan.pcap wan.pcap              # paired LAN+WAN
./voip-triage.py lan.pcap wan.pcap --keep-wavs  # keep extracted audio
./voip-triage.py lan.pcap --wave                # animated sine-wave indicator
./voip-triage.py -d ./pcaps                     # batch a directory; auto-pair LAN/WAN
./voip-triage.py lan.pcap --min-packets 50      # include short / failed calls
./voip-triage.py lan.pcap --no-audio            # never write call audio to disk
```

## tcp-triage.py

Groups packets into TCP flows (by `tcp.stream`) and emits per-flow diagnoses:

- `RETRANSMITS(X%)` — retransmit rate over the flow exceeds threshold
- `OUT-OF-ORDER(X%)` — segment reordering (LAG mishash, multipath, middlebox)
- `DUP-ACKS(N)` — duplicate-ack storm (loss signalling)
- `WINDOW-STALL(N)` — receiver advertised zero window / window-full N times
- `RST-MID-FLOW` — RST after data was exchanged (not a clean close)
- `SPURIOUS-RETRANS(N)` — data resent that the receiver had already ACKed
  (kept apart from `RETRANSMITS`; `RETRANSMITS(X%,fast=N)` shows fast ones)
- `CAPTURE-DUPLICATES(N)` — the same frame captured twice within 0.5 ms (a
  repeat of the previous packet in that direction with the same IP ID,
  sequence, ack, length, window and flags); excluded from every other count
- `SLOW-HANDSHAKE(Xms)` — SYN→SYN/ACK delta beyond threshold
- `REFUSED` — the SYN was answered with a RST
- `HALF-OPEN(no-synack)` — SYN with no SYN/ACK (unreachable / filtered)
- `HALF-OPEN(unconfirmed)` — SYN/ACK seen, but no ACK of its sequence + 1 or
  data from the client
- `UNKNOWN(incomplete:N)` — N packets had repeated fields and were set aside
- `KEEPALIVE-STORM(N)` — abnormally many TCP keepalives

Flows under `--min-packets` (default 10) are skipped and counted in the
summary, except failed handshakes, which are always reported. Sequence
analysis is forced on (`-o tcp.analyze_sequence_numbers:TRUE`), so a Wireshark
profile that disables it can't turn every flow GOOD. IPv6 flows are analysed
and shown with their addresses.

`NAGLE+DELACK` is intentionally not emitted — reliable detection needs per-RTT
correlation that yields more false positives than signal. Thresholds are
tunable via flags (`--retransmit-pct`, `--slow-handshake-ms`, …).

### Quickstart (tcp)

```bash
./tcp-triage.py capture.pcap                    # single capture
./tcp-triage.py lan.pcap wan.pcap               # each analysed independently
./tcp-triage.py capture.pcap --min-packets 4    # short test captures
```

## dns-triage.py

Pairs DNS queries with responses on address family, both addresses and ports,
transport, transaction id and the full question (name, type, class), and
emits per-client diagnoses:

- `NO-RESPONSE(N)` — queries with no matching response (also catches EDNS-drop)
- `SLOW-RESOLUTION(Xms)` — slowest answered query exceeded the latency cutoff
- `NXDOMAIN-SPIKE(X%)` — share of responses that were NXDOMAIN
- `SERVFAIL(X%)` — share that were SERVFAIL (upstream recursion failures)
- `SHORT-TTL(N)` — answers carrying TTL 0 (cache thrashing)
- `RECURSION-DESIRED-DENIED(N)` — RD set but RA cleared (resolver declined)
- `TRUNCATED-NO-RETRY(N)` — TC=1 UDP responses with no TCP query for the same
  question to the same server within 10 s
- `RETRIES(N)` — repeat attempts of a transaction that was then answered or not
  (a lost first try); shown for any query answered only after a retry, else
  from `--no-response-min` repeats. `NO-RESPONSE` counts transactions, not
  attempts
- `UNMATCHED-REPLIES(N)` — replies that match no query (another resolver or
  port, spoofing, or a query from before the capture)
- `FORMERR(N)` / `REFUSED(N)` — replies with that rcode; a FORMERR with no
  question section is matched on the server, ID and ports
- `UNKNOWN(incomplete:N)` — N messages could not be examined (fields that
  don't line up, such as a questionless message among several in one TCP
  segment)

A transaction is one ID and question on one path (client port, server port,
transport and, over TCP, the connection): the same ID and question on another
port, over TCP, or on a later TCP connection is a separate transaction, never
a retry, so a reply on a new connection never erases an earlier unanswered
query. Several messages in one TCP segment are split and
each counted; tunnelled queries are read by their inner header. Response
latency uses tshark's own `dns.time`, or the time since the matching query when
tshark leaves it empty; a query answered only after a retry is timed from its
first attempt, the wait the user saw. Clients under `--min-queries`
(default 5) are skipped and counted in the summary. Thresholds are tunable
(`--slow-ms`, `--nxdomain-pct`, `--no-response-min`, …).

### Quickstart (dns)

```bash
./dns-triage.py capture.pcap                     # single capture
./dns-triage.py capture.pcap --slow-ms 250       # stricter latency cutoff
./dns-triage.py capture.pcap --min-queries 1     # short test captures
```

## Prerequisites

- Python 3.10+ (stdlib only — no pip install). macOS's `/usr/bin/python3` may be
  older; the tools refuse to run below 3.10 and say so.
- `tshark` (Wireshark CLI) — packet dissection. Pcaps are untrusted input and
  tshark dissectors get regular security fixes: use a current Wireshark release
  (https://www.wireshark.org/download.html). Ubuntu 24.04's packaged 4.2.2 has
  not had the 4.2.x security fixes.
- `mergecap` (ships with Wireshark) — auto-pair LAN/WAN inputs
- `sox` — optional, voip-triage only: audio RMS / silence detection. Without it
  the tools still run and tag calls `AUDIO-UNCHECKED(no-sox)`.

Install:

| | macOS | Debian / Ubuntu |
|---|---|---|
| Python 3.10+ | python.org installer, or `brew install python` | distro `python3` |
| tshark, mergecap | Wireshark installer from wireshark.org, or `brew install wireshark` | `apt install tshark` (or the Wireshark stable PPA for a current build) |
| sox | `brew install sox` | `apt install sox` |

Check with `which tshark sox python3` and `python3 --version` before a run.

On Debian or Ubuntu, `sudo apt install tshark sox` is enough: `mergecap` comes
from `wireshark-common`, which `tshark` pulls in. The tools only read capture
files, so you don't need to join the `wireshark` group or run anything as root.

## Install

There is nothing to build. Clone the repository and run the tools in place:

```bash
git clone https://github.com/Benjamin-Connelly/capstat.git
cd capstat
./voip-triage.py --help
```

## Development

Stdlib-only at runtime (no pip install). Dev tooling:

```bash
ruff check .       # lint
python3 -m pytest  # tests (synthesize pcaps via tests/pcaps.py, run real tshark)
```

Tests build TCP pcaps by hand from a stdlib packet builder (`tests/pcaps.py`)
and exercise the real tshark dissection path — no mocking. The hyphenated CLIs
are loaded by path in tests (`tests/conftest.py::load_cli`).

## Layout

With tools #2 and #3 landed, the suite follows the file-per-tool layout: one
single-file CLI per domain at the repo root, with genuinely shared primitives
(endpoint classification, the tshark field-dump wrapper) in
[`_common.py`](_common.py). A `capstat` package with subcommands remains the
eventual end-state; it is not built ahead of need.

## Known limits (beta)

v0.1.0-beta.2 is for interactive spot checks. A GOOD row means the packets
read showed no problem, not a standalone verdict on the call or flow.

- **Read stderr too.** Packets set aside (unreadable fields, tunnelled TCP)
  are reported there; not every such loss reaches the stdout footer yet.
- tcp-triage: two capture copies interleaved as A, B, A', B' count as
  retransmissions instead of `CAPTURE-DUPLICATES`.
- tcp-triage: a SYN/ACK that acknowledges the wrong sequence is not flagged;
  only the final ACK is checked.
- tcp-triage: tunnelled TCP that is discarded shows only on stderr and does
  not mark the run INCOMPLETE.
- voip-triage: the silence thresholds for LOW-VOLUME and DEAD-CALL are rules
  of thumb, checked against public sample calls only.
- voip-triage: a loss burst that spans a mid-call packet-time change (for
  example 20 ms to 30 ms) can be measured up to one packet short, so a burst
  right at 200 ms may read just under the LOSS-BURST threshold.
- voip-triage: a stall after which the sender re-anchors its RTP timestamp
  forward by the stall length is labelled PAUSE rather than GAP. It is still
  reported, never GOOD.
- Tested with TShark 4.2.2 only.

## Status

Beta. Single-file CLIs, kept simple by design — each tool readable in one sitting.
Bug reports are welcome as GitHub issues: include the command, the output and
your `tshark --version`, but never attach a capture or a WAV from a real network.

## Security

Captures are untrusted input to tshark's dissectors. Read [SECURITY.md](SECURITY.md)
before analysing captures from someone else, and for how to report a vulnerability.

## Credits

capstat is built by Benjamin-Connelly, with claude and codex as contributors.
Both are AI coding agents: they wrote and reviewed code, tests and docs.
Benjamin Connelly directs the work and decides every release.

## License

MIT. See [LICENSE](LICENSE).
