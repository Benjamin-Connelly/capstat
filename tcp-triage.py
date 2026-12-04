#!/usr/bin/env python3
"""tcp-pcap-triage — diagnose TCP-layer pathologies from pcap files.

Second citizen in the capstat suite (after voip-triage.py). Targets the things
that surface as "the connection is slow", "the transfer stalls", or "it keeps
resetting" — without the user knowing TCP is the layer at fault.

Diagnoses (each flow gets zero or more):
  RETRANSMITS(X%)     retransmit rate over the flow exceeds threshold
  OUT-OF-ORDER(X%)    segment reordering exceeds threshold (LAG mishash,
                      multipath, or a reordering middlebox)
  DUP-ACKS(N)         duplicate-ack storm (loss signalling / fast-retransmit
                      pressure)
  WINDOW-STALL(N)     receiver advertised zero window / window-full N times
                      (receiver app not draining its socket buffer)
  RST-MID-FLOW        RST seen after data was exchanged (firewall, middlebox
                      idle-timeout, or app crash — not a clean close)
  SLOW-HANDSHAKE(Xms) SYN→SYN/ACK delta beyond threshold (path latency or a
                      slow-to-accept server)
  HALF-OPEN          SYN observed with no matching SYN/ACK (server unreachable,
                      filtered port, or SYN-flood-style backlog drop)
  KEEPALIVE-STORM(N)  abnormally many TCP keepalives (idle-connection churn)

NAGLE+DELACK is intentionally NOT emitted: distinguishing a genuine
Nagle/delayed-ACK interaction from normal small-write traffic requires per-RTT
correlation that produces more false positives than signal on real captures.
The tags above are the reliable indicators; a flaky tag is worse than none.

Inputs: one or more pcaps. Each is analysed independently (flows are grouped by
tshark's `tcp.stream`, which is per-file). Cross-pcap LAN/WAN differential —
"retransmits on WAN but clean on LAN" — is a future enhancement, not v1.

Usage:
  ./tcp-triage.py capture.pcap
  ./tcp-triage.py lan.pcap wan.pcap
  ./tcp-triage.py capture.pcap --min-packets 4 --retransmit-pct 1.0
"""
import argparse
import shutil
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from _common import flag, is_private, print_footer, truthy, tshark_fields, values

# Field columns pulled per packet, in order. Index constants below MUST stay in
# sync with this list.
FIELDS = [
    "tcp.stream",          # 0  flow id (per file)
    "ip.src",              # 1
    "tcp.srcport",         # 2
    "ip.dst",              # 3
    "tcp.dstport",         # 4
    "frame.time_epoch",    # 5
    "tcp.len",             # 6  payload bytes
    "tcp.flags.syn",       # 7
    "tcp.flags.ack",       # 8
    "tcp.flags.reset",     # 9
    "tcp.analysis.retransmission",   # 10
    "tcp.analysis.duplicate_ack",    # 11
    "tcp.analysis.out_of_order",     # 12
    "tcp.analysis.zero_window",      # 13
    "tcp.analysis.window_full",      # 14
    "tcp.analysis.keep_alive",       # 15
    "tcp.analysis.fast_retransmission",      # 16
    "tcp.analysis.spurious_retransmission",  # 17
    "ip.id",               # 18 \
    "tcp.seq_raw",         # 19  } identical on a capture duplicate
    "tcp.ack_raw",         # 20 /
    "ipv6.src",            # 21 the address when the flow is IPv6
    "ipv6.dst",            # 22
    "tcp.window_size_value",  # 23 \ also identical on a capture duplicate:
    "tcp.flags",           # 24 / a window update differs only here
]
(I_STREAM, I_SIP, I_SPORT, I_DIP, I_DPORT, I_TIME, I_LEN, I_SYN, I_ACK, I_RST,
 I_RETRANS, I_DUPACK, I_OOO, I_ZWIN, I_WFULL, I_KEEP, I_FAST,
 I_SPURIOUS, I_IPID, I_SEQ, I_ACKNO, I_SIP6, I_DIP6, I_WIN, I_FLAGS) = range(len(FIELDS))

# The same frame captured twice (a SPAN plus a host tap, two interfaces of a
# bridge) arrives microseconds apart with identical IP ID, sequence, ack and
# length, window and flags; tshark then calls the copy a retransmission. A real retransmission
# waits at least one round trip. Copies inside this window are dropped.
DUP_WINDOW_S = 0.0005

# A Wireshark profile can turn sequence analysis off, which silently empties
# every tcp.analysis.* field: a retransmitting flow would read GOOD. Force it.
TSHARK_OPTS = ["-o", "tcp.analyze_sequence_numbers:TRUE"]
# Expert flags may repeat within one packet ("1,1"): presence is what counts.
MULTI = frozenset(f for f in FIELDS if f.startswith("tcp.analysis."))


@dataclass
class Thresholds:
    """Diagnosis cutoffs. Defaults are tuned for "obvious problem" rather than
    "statistically interesting" — this is a triage tool, not a profiler."""
    retransmit_pct: float = 2.0
    ooo_pct: float = 1.0
    dup_ack_min: int = 10
    slow_handshake_ms: float = 200.0
    keepalive_min: int = 10
    min_packets: int = 10


class Flow:
    """Per-`tcp.stream` accumulator. The client is whichever endpoint sent the
    SYN; if no SYN is in the capture (started mid-flow) we fall back to the
    first packet's source, and HALF-OPEN/SLOW-HANDSHAKE simply don't fire."""

    __slots__ = (
        "stream", "client", "server", "pkts", "data_pkts", "bytes",
        "retransmits", "dup_acks", "out_of_order", "zero_windows", "keepalives",
        "saw_syn", "saw_synack", "saw_rst", "_syn_time", "_synack_time",
        "fast_retransmits", "spurious", "refused", "confirmed", "incomplete",
        "duplicates", "_last_seen", "_synack_seq",
    )

    def __init__(self, stream: str):
        self.stream = stream
        self.client: tuple[str, str] | None = None
        self.server: tuple[str, str] | None = None
        self.pkts = 0
        self.data_pkts = 0
        self.bytes = 0
        self.retransmits = 0
        self.dup_acks = 0
        self.out_of_order = 0
        self.zero_windows = 0
        self.keepalives = 0
        self.saw_syn = False
        self.saw_synack = False
        self.saw_rst = False
        self._syn_time: float | None = None
        self._synack_time: float | None = None
        self.fast_retransmits = 0
        self.spurious = 0
        self.refused = False      # RST answered the SYN before any SYN/ACK
        self.confirmed = False    # client ACKed after the SYN/ACK
        self.incomplete = 0       # packets set aside (repeated fields)
        self.duplicates = 0       # capture duplicates, excluded from all counts
        self._last_seen: dict[tuple, tuple[tuple, float]] = {}
        self._synack_seq: int | None = None   # raw sequence of the SYN/ACK

    def update(self, row: list[str]) -> None:
        src = (row[I_SIP] or row[I_SIP6], row[I_SPORT])
        dst = (row[I_DIP] or row[I_DIP6], row[I_DPORT])
        try:
            t = float(row[I_TIME])
        except ValueError:
            t = None
        ident = (src, row[I_IPID], row[I_SEQ], row[I_ACKNO], row[I_LEN],
                 row[I_WIN], row[I_FLAGS])
        # Only the previous packet in the same direction can be the original:
        # a window of 5000, 0, 5000 is two updates, not a copy of the first.
        prev = self._last_seen.get(src)
        if t is not None:
            self._last_seen[src] = (ident, t)
        if (prev is not None and t is not None and prev[0] == ident
                and 0 <= t - prev[1] < DUP_WINDOW_S):
            self.duplicates += 1
            return
        self.pkts += 1

        try:
            tlen = int(row[I_LEN] or 0)
        except ValueError:
            tlen = 0
        if tlen > 0:
            self.data_pkts += 1
            self.bytes += tlen

        syn, ack, rst = flag(row[I_SYN]), flag(row[I_ACK]), flag(row[I_RST])

        if syn and not ack:               # client SYN
            self.saw_syn = True
            if self.client is None:
                self.client, self.server = src, dst
            if self._syn_time is None and t is not None:
                self._syn_time = t
        elif syn and ack:                 # server SYN/ACK
            self.saw_synack = True
            if self.client is None:       # capture started on the SYN/ACK
                self.client, self.server = dst, src
            if self._synack_time is None and t is not None:
                self._synack_time = t
            if self._synack_seq is None:
                try:
                    self._synack_seq = int(row[I_SEQ])
                except ValueError:
                    pass

        if self.client is None:  # no handshake seen yet — first wins
            self.client, self.server = src, dst

        if (self.saw_synack and src == self.client and ack and not syn and not rst
                and self._acks_synack(row[I_ACKNO])):
            self.confirmed = True
        if rst:
            self.saw_rst = True
            if self.saw_syn and not self.saw_synack and src == self.server:
                self.refused = True
        # Spurious retransmissions (a duplicate capture, or the receiver had
        # the data already) are kept apart from real ones.
        # A repeated SYN is a handshake retry, reported by the handshake check.
        if syn:
            pass
        elif truthy(row[I_SPURIOUS]):
            self.spurious += 1
        elif truthy(row[I_RETRANS]) or truthy(row[I_FAST]):
            self.retransmits += 1
            if truthy(row[I_FAST]):
                self.fast_retransmits += 1
        if truthy(row[I_DUPACK]):
            self.dup_acks += 1
        if truthy(row[I_OOO]):
            self.out_of_order += 1
        if truthy(row[I_ZWIN]) or truthy(row[I_WFULL]):
            self.zero_windows += 1
        if truthy(row[I_KEEP]):
            self.keepalives += 1

    def _acks_synack(self, ack_raw: str) -> bool:
        """The final handshake ACK must acknowledge the SYN/ACK's sequence
        number plus one. Unknown SYN/ACK sequence: accept any ACK."""
        if self._synack_seq is None:
            return True
        try:
            return int(ack_raw) == (self._synack_seq + 1) % 2**32
        except ValueError:
            return False

    @property
    def handshake_ms(self) -> float | None:
        if self._syn_time is None or self._synack_time is None:
            return None
        return (self._synack_time - self._syn_time) * 1000.0


def handshake_state(f: Flow) -> str | None:
    """REFUSED, HALF-OPEN(no-synack), HALF-OPEN(unconfirmed) or None."""
    if f.saw_syn and not f.saw_synack:
        return "REFUSED" if f.refused else "HALF-OPEN(no-synack)"
    if f.saw_synack and not f.confirmed and f.data_pkts == 0:
        return "HALF-OPEN(unconfirmed)"
    return None


def parse_flows(rows: list[list[str]]) -> dict[str, Flow]:
    """Group raw tshark field rows into per-stream Flow accumulators. Rows
    tshark_fields set aside mark their flows incomplete."""
    flows: dict[str, Flow] = {}
    for parts in getattr(rows, "incomplete", []):
        for stream in values(parts[I_STREAM]) if parts else []:
            flows.setdefault(stream, Flow(stream)).incomplete += 1
    for row in rows:
        stream = row[I_STREAM].strip()
        if stream == "":
            continue
        f = flows.get(stream)
        if f is None:
            f = flows[stream] = Flow(stream)
        f.update(row)
    return flows


def diagnose(f: Flow, cfg: Thresholds) -> list[str]:
    """Independent checks → list of diagnosis tags (empty list == healthy)."""
    issues: list[str] = []

    if f.pkts:
        ret_pct = f.retransmits / f.pkts * 100
        if ret_pct > cfg.retransmit_pct:
            fast = f",fast={f.fast_retransmits}" if f.fast_retransmits else ""
            issues.append(f"RETRANSMITS({ret_pct:.1f}%{fast})")
        sp_pct = f.spurious / f.pkts * 100
        if sp_pct > cfg.retransmit_pct:
            issues.append(f"SPURIOUS-RETRANS({f.spurious})")
        ooo_pct = f.out_of_order / f.pkts * 100
        if ooo_pct > cfg.ooo_pct:
            issues.append(f"OUT-OF-ORDER({ooo_pct:.1f}%)")

    if f.dup_acks >= cfg.dup_ack_min:
        issues.append(f"DUP-ACKS({f.dup_acks})")
    if f.zero_windows > 0:
        issues.append(f"WINDOW-STALL({f.zero_windows})")
    if f.keepalives >= cfg.keepalive_min:
        issues.append(f"KEEPALIVE-STORM({f.keepalives})")

    # handshake health — a failed handshake and slow-handshake are exclusive
    hs_state = handshake_state(f)
    if hs_state:
        issues.append(hs_state)
    else:
        hs = f.handshake_ms
        if hs is not None and hs > cfg.slow_handshake_ms:
            issues.append(f"SLOW-HANDSHAKE({hs:.0f}ms)")

    if f.saw_rst and f.data_pkts > 0:
        issues.append("RST-MID-FLOW")
    if f.duplicates:
        issues.append(f"CAPTURE-DUPLICATES({f.duplicates})")
    if f.incomplete:
        issues.append(f"UNKNOWN(incomplete:{f.incomplete})")

    return issues


def _endpoint(ep: tuple[str, str] | None) -> str:
    if not ep:
        return "?"
    ip, port = ep
    tag = "" if is_private(ip) else "*"   # * marks a public endpoint
    return f"{ip}:{port}{tag}"


def triage_pcap(pcap: Path, cfg: Thresholds, summary: dict[str, int],
                header: str | None, skipped: list[int] | None = None) -> int:
    rows = tshark_fields(pcap, FIELDS, display_filter="tcp", extra_opts=TSHARK_OPTS,
                        multi=MULTI)
    if rows.incomplete:
        print(f"[!] {pcap}: {len(rows.incomplete)} packet(s) had repeated or malformed "
              f"fields and were set aside; their flows say UNKNOWN(incomplete)",
              file=sys.stderr)
    flows = parse_flows(rows)
    if skipped is None:
        skipped = [0]

    evaluated = 0
    for _stream, f in sorted(flows.items(), key=lambda kv: int(kv[0])):
        # A failed handshake never reaches --min-packets (a client gives up
        # after a handful of retries), so handshake failures are always shown.
        if f.pkts < cfg.min_packets and handshake_state(f) is None:
            skipped[0] += 1
            continue
        if evaluated == 0 and header:
            print(header)
        evaluated += 1

        issues = diagnose(f, cfg)
        verdict = ",".join(issues) if issues else "GOOD"
        summary[verdict] += 1

        ret_pct = f.retransmits / f.pkts * 100 if f.pkts else 0.0
        ooo_pct = f.out_of_order / f.pkts * 100 if f.pkts else 0.0
        hs = f.handshake_ms
        hs_str = f"{hs:.0f}" if hs is not None else "-"
        print(
            f"{_endpoint(f.client):>22} "
            f"{_endpoint(f.server):>22} "
            f"{f.pkts:>6} "
            f"{ret_pct:>6.1f} "
            f"{ooo_pct:>6.1f} "
            f"{f.dup_acks:>6} "
            f"{hs_str:>7}  "
            f"{verdict}"
        )
    return evaluated


def main() -> None:
    ap = argparse.ArgumentParser(
        description="TCP pcap triage — detect retransmits, reordering, "
                    "window stalls, resets and handshake failures per flow.")
    ap.add_argument("pcaps", type=Path, nargs="+", help="one or more pcap files")
    ap.add_argument("--min-packets", type=int, default=Thresholds.min_packets,
                    help="skip flows with fewer than this many packets "
                         f"(default {Thresholds.min_packets})")
    ap.add_argument("--retransmit-pct", type=float,
                    default=Thresholds.retransmit_pct,
                    help="retransmit %% of flow packets to flag "
                         f"(default {Thresholds.retransmit_pct})")
    ap.add_argument("--ooo-pct", type=float, default=Thresholds.ooo_pct,
                    help="out-of-order %% of flow packets to flag "
                         f"(default {Thresholds.ooo_pct})")
    ap.add_argument("--dup-ack-min", type=int, default=Thresholds.dup_ack_min,
                    help="dup-ack count to flag a storm "
                         f"(default {Thresholds.dup_ack_min})")
    ap.add_argument("--slow-handshake-ms", type=float,
                    default=Thresholds.slow_handshake_ms,
                    help="SYN→SYN/ACK ms to flag a slow handshake "
                         f"(default {Thresholds.slow_handshake_ms})")
    ap.add_argument("--keepalive-min", type=int,
                    default=Thresholds.keepalive_min,
                    help="keepalive count to flag a storm "
                         f"(default {Thresholds.keepalive_min})")
    args = ap.parse_args()

    if not shutil.which("tshark"):
        sys.exit("tshark not on PATH")
    for p in args.pcaps:
        if not p.is_file():
            sys.exit(f"pcap not readable: {p}")

    cfg = Thresholds(
        retransmit_pct=args.retransmit_pct,
        ooo_pct=args.ooo_pct,
        dup_ack_min=args.dup_ack_min,
        slow_handshake_ms=args.slow_handshake_ms,
        keepalive_min=args.keepalive_min,
        min_packets=args.min_packets,
    )

    hdr = (f"{'client':>22} {'server':>22} "
           f"{'pkts':>6} {'ret%':>6} {'ooo%':>6} {'dupack':>6} {'hs_ms':>7}  "
           f"diagnoses")
    multi = len(args.pcaps) > 1

    summary: dict[str, int] = defaultdict(int)
    skipped = [0]
    total = 0
    header_done = False
    for pcap in args.pcaps:
        group_header = None
        if not header_done:
            group_header = hdr + "\n" + "-" * len(hdr)
        if multi:
            file_line = f"=== {pcap.name} ==="
            group_header = (group_header + "\n" + file_line
                            if group_header else file_line)
        n = triage_pcap(pcap, cfg, summary, group_header, skipped)
        if n > 0:
            header_done = True
        total += n

    print()
    print_footer(summary, "flow", f"=== {total} flow(s) ≥{cfg.min_packets} pkts (or a "
                 f"failed handshake) across {len(args.pcaps)} pcap(s) ===")
    if skipped[0]:
        print(f"  {skipped[0]} flow(s) below --min-packets={cfg.min_packets} NOT analysed")
    if total == 0:
        print(f"\n[*] No flows met --min-packets={cfg.min_packets}. "
              f"Lower it for short captures.", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
