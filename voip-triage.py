#!/usr/bin/env python3
"""
voip-pcap-triage — diagnose VoIP call complaints from pcap files.

Diagnoses (each call gets zero or more):
  ONE-WAY            one direction silent / no audio
  DEAD-CALL          both directions silent
  EARLY-MEDIA-STUCK  ringback/announcement only, never bridged to media
  PACKET-LOSS(X%)    RTP sequence gaps > 1% (network-side choppy/missing audio)
  HIGH-JITTER(...)   RFC 3550 interarrival jitter, mean > 20ms
  GAP(Xms)           a single transit-time stall > 500ms (a sender pause is not)
  ROBOTIC-RISK       jitter + loss combination that triggers PLC concealment
                     (this is what "robotic voice" sounds like)
  LOW-VOLUME(side)   speech detected but RMS < -40 dB on a direction
  SHORT-CALL         duration < 5 seconds (likely failed connect / drop)
  PREMATURE-END(Xs)  one direction stopped >5s before the other (drop)
  GW-LATENCY(Xms)    (LAN+WAN pcaps) GW transit > 50ms, both directions
                     medians averaged so the capture clock offset cancels
  GW-LOSS(out=N,..)  (LAN+WAN pcaps) packets in but not out of the GW, per
                     direction, inside the window both captures saw
  NO-AUDIO           neither direction carried any RTP for the call
  IMBALANCE(X%)      one direction sent far fewer packets than the other
  AUDIO-UNCHECKED(r) audio was not analysed (no sox, --no-audio, a codec other
                     than G.711, or payload that looks encrypted/SRTP), so the
                     silence-based ONE-WAY/DEAD-CALL/LOW-VOLUME checks did not run
  AUDIO-UNCHECKED(codec-change)  one direction switched payload type, so no
                     single decoder fits it
  UNKNOWN(reason)    a metric could not be computed: jitter:clock-rate (dynamic
                     payload type with no SDP for its own address and port),
                     gw:<why> (LAN/WAN not matched, or an SSRC with too little
                     overlap between the captures)

Inputs: one or more pcaps. If two are given (e.g. LAN + WAN capture of the
same flows), cross-pcap diagnostics activate, joining packets on SSRC,
sequence number and RTP timestamp.

Usage:
  ./voip-triage.py lan.pcap
  ./voip-triage.py lan.pcap wan.pcap
  ./voip-triage.py lan.pcap wan.pcap --keep-wavs
  ./voip-triage.py lan.pcap --wave         # add sine-wave indicator
  ./voip-triage.py -d ./pcaps              # batch a directory; auto-pair LAN/WAN
                                           # by matching IP / MAC / shared stem
                                           # token in filename (e.g. 192.168.0.4-
                                           # lan.pcap + 192.168.0.4-wan.pcap, or
                                           # voip-lan.pcap + voip-wan.pcap).
                                           # Extensions: pcap, pcapng, cap.
                                           # tcpdump -C rotated parts
                                           # (<stem>.pcap0/1/2/…) are auto-merged
                                           # via mergecap into a single capture
                                           # before pairing.
"""
import argparse
import ipaddress
import math
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path

from _common import (
    TsharkError,
    is_private,
    note_incomplete,
    print_footer,
    tshark_fields,
    values,
)

SR = 8000

# --------------------------------------------------------------------------- #
# scrolling sine-wave indicator (only with --wave)                            #
# --------------------------------------------------------------------------- #

_BARS = " ▁▂▃▄▅▆▇█"
_WIDTH = 64
_FRAME_COUNT = 16
_FREQ = 2.5

def _sine_row(phase):
    out = []
    for x in range(_WIDTH):
        v = math.sin(2 * math.pi * _FREQ * x / _WIDTH + phase)
        idx = int(round((v + 1) / 2 * (len(_BARS) - 1)))
        out.append(_BARS[idx])
    return "  " + "".join(out)

FRAMES = [_sine_row(i * 2 * math.pi / _FRAME_COUNT) for i in range(_FRAME_COUNT)]


class Indicator:
    """ANSI-cursor footer animation (only when --wave AND stderr is a TTY)."""

    def __init__(self, enabled=True):
        self.enabled = enabled and sys.stderr.isatty()
        self.stop_event = threading.Event()
        self.thread = None
        self.lock = threading.Lock()
        self.frame_idx = 0
        self.lines_drawn = 0
        self.status_text = ""

    def start(self, status_text=""):
        self.status_text = status_text
        if not self.enabled:
            return
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def set_status(self, text):
        self.status_text = text

    def stop(self):
        if not self.enabled:
            return
        self.stop_event.set()
        if self.thread:
            self.thread.join()
        with self.lock:
            self._erase()

    def emit(self, line):
        with self.lock:
            if self.enabled:
                self._erase()
            sys.stdout.write(line + "\n")
            sys.stdout.flush()

    def _loop(self):
        while not self.stop_event.wait(0.20):
            with self.lock:
                self._draw()
                self.frame_idx += 1

    def _draw(self):
        body = [FRAMES[self.frame_idx % len(FRAMES)]]
        if self.status_text:
            body.append(f"  status: {self.status_text}")
        self._erase()
        for line in body:
            sys.stderr.write(line + "\n")
        self.lines_drawn = len(body)
        sys.stderr.flush()

    def _erase(self):
        if self.lines_drawn > 0:
            sys.stderr.write(f"\x1b[{self.lines_drawn}A\x1b[J")
            sys.stderr.flush()
            self.lines_drawn = 0


# --------------------------------------------------------------------------- #
# pcap + RTP stream parsing                                                   #
# --------------------------------------------------------------------------- #

# Static payload types (RFC 3551): name and RTP clock rate. Dynamic types
# (96-127) take theirs from an SDP a=rtpmap line of the media section that
# announced the stream's address and port (c= plus m=), never from another.
STATIC_PT = {0: ("PCMU", 8000), 3: ("GSM", 8000), 4: ("G723", 8000),
             5: ("DVI4", 8000), 6: ("DVI4", 16000), 7: ("LPC", 8000),
             8: ("PCMA", 8000), 9: ("G722", 8000), 10: ("L16", 44100),
             11: ("L16", 44100), 12: ("QCELP", 8000), 13: ("CN", 8000),
             14: ("MPA", 90000), 15: ("G728", 8000), 16: ("DVI4", 11025),
             17: ("DVI4", 22050), 18: ("G729", 8000)}
RTP_FIELDS = ["frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
              "udp.srcport", "udp.dstport", "rtp.ssrc", "rtp.seq",
              "rtp.timestamp", "rtp.p_type"]
RTP_OPTS = ["-o", "rtp.heuristic_rtp:TRUE"]
# Addresses may repeat when RTP is tunnelled (IP-in-IP, GRE): the last
# occurrence is the innermost header, the one the call itself uses.
RTP_MULTI = frozenset({"ip.src", "ip.dst", "ipv6.src", "ipv6.dst"})
# Payload types that carry no audio of their own: comfort noise and DTMF.
NON_AUDIO = {"CN", "TELEPHONE-EVENT"}
SEQ_JUMP = 3000      # a sequence jump beyond this is a source restart, not loss
MIN_OVERLAP = 20     # packets two captures must share to judge a gateway leg


def _norm_ip(ip):
    try:
        return ipaddress.ip_address(ip).compressed
    except ValueError:
        return None


def parse_sdp_media(text):
    """[(address, port, {payload type: (codec, clock rate)})] for each m=
    section of every SDP body in `text`. The address is the section's own c=
    line, else the session-level c=. A section with no address, port 0 or a
    hostname instead of an IP literal is left out."""
    out, session_c, media = [], None, []

    def flush():
        for m in media:
            addr = _norm_ip(m["c"] or session_c or "")
            if addr and m["port"]:
                out.append((addr, m["port"], m["maps"]))
        media.clear()

    in_sdp = False
    for ln in text.replace("\r", "\n").split("\n"):
        ln = ln.strip()
        if ln.startswith("v="):
            flush()
            session_c, in_sdp = None, True
        elif not in_sdp:
            continue
        elif ln.startswith("c="):
            parts = ln[2:].split()
            addr = parts[2].split("/")[0] if len(parts) >= 3 else None
            if media:
                media[-1]["c"] = addr
            else:
                session_c = addr
        elif ln.startswith("m="):
            parts = ln[2:].split()
            try:
                port = int(parts[1].split("/")[0])
            except (IndexError, ValueError):
                port = 0
            media.append({"port": port, "c": None, "maps": {}})
        elif ln.lower().startswith("a=rtpmap:") and media:
            m = re.match(r"\s*(\d+)\s+([^/\s]+)/(\d+)", ln[9:])
            if m:
                pt, name, rate = int(m.group(1)), m.group(2).upper(), int(m.group(3))
                prev = media[-1]["maps"].get(pt)
                media[-1]["maps"][pt] = (name, rate) if prev in (None, (name, rate)) else None
    flush()
    return out


def sdp_rtpmaps(pcap):
    """{(address, port): {payload type: (codec name, clock rate)}} from every
    SDP media section in the capture. A type mapped to two different rates
    for one address and port is left out, so its clock rate reads as unknown
    rather than guessed."""
    fields = ["udp.payload", "tcp.payload", "tcp.reassembled.data"]
    rows = tshark_fields(pcap, fields, display_filter="sdp", multi=set(fields))
    seen = defaultdict(lambda: defaultdict(set))
    for udp, tcp, reasm in rows:
        raw = (values(reasm) or values(tcp) or values(udp) or [""])[-1]
        try:
            text = bytes.fromhex(raw.replace(":", "")).decode("utf-8", "replace")
        except ValueError:
            continue
        for addr, port, maps in parse_sdp_media(text):
            for pt, v in maps.items():
                seen[(addr, port)][pt].add(v)
    return {ep: {pt: next(iter(v)) for pt, v in m.items() if len(v) == 1 and None not in v}
            for ep, m in seen.items()}


def stream_pts(pts, sdp, src, sport, dst, dport):
    """Payload types for one stream: the static table plus the dynamic types
    announced in SDP for the stream's receiver, then its sender (symmetric
    RTP). RTP no SDP announced gets no dynamic mapping."""
    out = dict(pts)
    for ip, port in ((src, sport), (dst, dport)):
        maps = sdp.get((_norm_ip(ip), port), {})
        out.update({pt: v for pt, v in maps.items() if pt >= 96})
    return out


def parse_streams(pcap):
    """Per-packet RTP fields from tshark, grouped into one dict per
    (source, destination, SSRC) stream with the metrics computed here, not
    read from tshark's `-z rtp,streams` table: that table's jitter breaks on
    RTP timestamp wrap and prints 0 for an unknown clock rate."""
    rows = tshark_fields(pcap, RTP_FIELDS, display_filter="rtp", extra_opts=RTP_OPTS,
                         multi=RTP_MULTI)
    if rows.incomplete:
        note_incomplete(f"{pcap}: {len(rows.incomplete)} RTP packet(s) had repeated or "
                        f"malformed fields and are not analysed")
    return build_streams(rows, pcap, STATIC_PT, sdp_rtpmaps(pcap))


def _ts_diff(a, b):
    """a - b for 32-bit RTP timestamps, wrap-safe and signed."""
    return ((a - b + 2**31) % 2**32) - 2**31


def build_streams(rows, pcap, pts, sdp=None):
    groups = defaultdict(list)
    bad = 0
    for r in rows:
        v4s, v4d, v6s, v6d = (values(r[i]) for i in (1, 2, 3, 4))
        try:
            t, sport, dport = float(r[0]), int(r[5]), int(r[6])
            seq, ts, pt = int(r[8]), int(r[9]), int(r[10])
        except ValueError:
            bad += 1
            continue
        # Both families in one packet (6in4, 4in6): which is inner is unknown.
        if (v4s or v4d) and (v6s or v6d) or not ((v4s and v4d) or (v6s and v6d)):
            bad += 1
            continue
        src, dst = (v4s, v4d) if v4s else (v6s, v6d)
        groups[(src[-1], sport, dst[-1], dport, r[7].lower())].append((t, seq, ts, pt))
    if bad:
        note_incomplete(f"{pcap}: {bad} RTP packet(s) with unreadable header fields "
                        f"are not analysed")
    out = []
    for (src, sport, dst, dport, ssrc), pkts in groups.items():
        pkts.sort(key=lambda p: p[0])
        st = stream_metrics(pkts, stream_pts(pts, sdp or {}, src, sport, dst, dport))
        st.update({"sip": src, "sport": sport, "dip": dst, "dport": dport,
                   "ssrc": ssrc, "pcap": pcap})
        out.append(st)
    return out


def stream_metrics(pkts, pts):
    """RFC 3550 sequence and jitter accounting for one stream's packets, in
    arrival order: [(time, seq, rtp_timestamp, payload_type)].

    Loss is expected minus unique received, over extended (wrap-aware)
    sequence numbers; a jump beyond SEQ_JUMP starts a new epoch instead of
    counting as loss. Duplicates are counted apart. Jitter is the RFC 3550
    interarrival estimate with the payload type's clock rate, or None when the
    rate is unknown. `gap_ms` is the largest single increase in transit time
    (a network stall); a sender pause, where the RTP timestamp advances with
    the clock, is not a gap."""
    pt = Counter(p[3] for p in pkts).most_common(1)[0][0]
    name, clock = pts.get(pt, (f"PT{pt}", None))
    seen, index = set(), {}
    epoch, base, top, expected, dups = 0, None, None, 0, 0
    jit = jsum = jmax = gap = max_delta = 0.0
    nj = 0
    prev = None
    for t, seq, ts, _pt in pkts:
        if top is None:
            ext = base = top = seq
        else:
            d = (seq - top) % 65536
            ext = top + d if d < 32768 else top - (65536 - d)
            if abs(ext - top) > SEQ_JUMP:
                expected += top - base + 1
                epoch += 1
                ext = base = top = seq
                prev = None        # a restarted source: no transit continuity
            top, base = max(top, ext), min(base, ext)
        if (epoch, ext) in seen:
            dups += 1
            continue
        seen.add((epoch, ext))
        index.setdefault((seq, ts), t)
        if prev is not None:
            arr_ms = (t - prev[0]) * 1000.0
            max_delta = max(max_delta, arr_ms)
            if clock:
                d_ms = arr_ms - _ts_diff(ts, prev[1]) / clock * 1000.0
                jit += (abs(d_ms) - jit) / 16
                jsum, nj, jmax = jsum + jit, nj + 1, max(jmax, jit)
                gap = max(gap, d_ms)
        prev = (t, ts)
    expected += top - base + 1
    received = len(seen)
    return {
        "start": pkts[0][0], "end": pkts[-1][0], "pt": name, "pt_num": pt,
        "pt_names": {pts.get(p[3], (f"PT{p[3]}", None))[0] for p in pkts},
        "clock": clock, "pkts": received, "lost": max(expected - received, 0),
        "dups": dups, "max_delta": max_delta,
        "mean_jitter": (jsum / nj if nj else 0.0) if clock else None,
        "max_jitter": jmax if clock else None, "gap_ms": gap, "index": index,
    }


def dedupe_by_ssrc(streams):
    """Same SSRC seen by multiple pcaps → keep that SSRC's rows from one pcap,
    preferring the pcap where it has a private endpoint (so the call identity
    is the phone, not the GW WAN IP). Within ONE pcap every row is kept: an
    SBC/B2BUA relays media with the SSRC unchanged, so one SSRC legitimately
    appears on two 4-tuples, and dropping one would fake a ONE-WAY. Also
    returns the full per-SSRC list for cross-pcap correlation."""
    by_ssrc = defaultdict(list)
    for s in streams:
        by_ssrc[s["ssrc"]].append(s)
    out = []
    for _ssrc, rows in by_ssrc.items():
        priv = [r for r in rows if is_private(r["sip"]) or is_private(r["dip"])]
        keep_pcap = (priv or rows)[0]["pcap"]
        out.extend(r for r in rows if r["pcap"] == keep_pcap)
    return out, by_ssrc


def pair_calls(streams):
    """Pair each call's two directions by (priv_ip, priv_port, pub_ip, pub_port).

    A single direction can contain multiple SSRCs — common when the phone
    holds/resumes, renegotiates codec, or restarts media after brief loss. We
    keep the largest SSRC as the representative stream (used for jitter / loss
    / audio extraction since it's the dominant leg), but aggregate packet and
    loss counts across ALL SSRCs in that direction. The aggregate totals power
    the IMBALANCE diagnostic in `diagnose()`, which catches calls where one
    side stops sending mid-call but the surviving audio still classifies as
    SPEECH (the per-SSRC view alone would miss this)."""
    calls = defaultdict(lambda: {
        "out": None, "in": None,
        "starts": [], "ends": [],
        "out_total_pkts": 0, "in_total_pkts": 0,
        "out_total_lost": 0, "in_total_lost": 0,
        "out_ssrcs": [], "in_ssrcs": [],
        "out_end": 0.0, "in_end": 0.0,
        "out_streams": [], "in_streams": [],
    })
    for r in streams:
        priv_src = is_private(r["sip"])
        priv_dst = is_private(r["dip"])
        if priv_src == priv_dst:
            # Both ends private (phone <-> on-prem PBX/SBC) or both public: no
            # LAN side to anchor on, so the lower endpoint plays "phone".
            priv_src = _ep_order(r["sip"], r["sport"]) < _ep_order(r["dip"], r["dport"])
        if priv_src:
            priv_ip, priv_port = r["sip"], r["sport"]
            pub_ip, pub_port = r["dip"], r["dport"]
            slot = "out"
        else:
            priv_ip, priv_port = r["dip"], r["dport"]
            pub_ip, pub_port = r["sip"], r["sport"]
            slot = "in"
        key = (priv_ip, priv_port, pub_ip, pub_port)
        if calls[key][slot] is None or r["pkts"] > calls[key][slot]["pkts"]:
            calls[key][slot] = r
        calls[key][f"{slot}_total_pkts"] += r["pkts"]
        calls[key][f"{slot}_total_lost"] += r["lost"]
        calls[key][f"{slot}_ssrcs"].append(r["ssrc"])
        calls[key][f"{slot}_streams"].append(r)
        calls[key]["starts"].append(r["start"])
        calls[key]["ends"].append(r["end"])
        calls[key][f"{slot}_end"] = max(calls[key][f"{slot}_end"], r["end"])
    return calls


def _ep_order(ip, port):
    try:
        return (int(ipaddress.ip_address(ip)), port)
    except ValueError:
        return (-1, port)


# --------------------------------------------------------------------------- #
# file discovery / pairing (for --dir mode)                                   #
# --------------------------------------------------------------------------- #

_IP_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
_MAC_RE = re.compile(r"((?:[0-9a-fA-F]{2}[:_-]?){5}[0-9a-fA-F]{2})")
_SIDE_RE = re.compile(r"\b(lan|wan)\b", re.IGNORECASE)
# Suffix form of the side token — used as a key fallback when the file
# name has no IP/MAC but follows a "<stem>-lan.pcap / <stem>-wan.pcap" pattern.
_LANWAN_END_RE = re.compile(r"[-_.]?(?:lan|wan)$", re.IGNORECASE)
# tcpdump -C rotation: "<base>.pcap0", "<base>.pcap1", ... (also pcapng).
_PART_RE = re.compile(r"^(?P<stem>.+\.(?:pcap|pcapng))(?P<num>\d+)$",
                      re.IGNORECASE)
_PCAP_EXTS = {".pcap", ".pcapng", ".cap"}


def _extract_key(stem: str) -> str | None:
    """Filename → pairing token. IP wins, then MAC, then the part of the stem
    before a trailing `-lan`/`-wan` (so `voip-lan.pcap` ↔ `voip-wan.pcap`
    pair under the shared key `voip`). MAC normalized to bare hex."""
    m = _IP_RE.search(stem)
    if m:
        return m.group(1)
    m = _MAC_RE.search(stem)
    if m:
        return re.sub(r"[:_-]", "", m.group(1)).lower()
    m = _LANWAN_END_RE.search(stem)
    if m:
        stripped = stem[:m.start()].rstrip("-_.")
        if stripped:
            return stripped
    return None


def _extract_side(stem: str) -> str | None:
    m = _SIDE_RE.search(stem)
    return m.group(1).lower() if m else None


def merge_capture_parts(directory: Path, work_dir: Path) -> list[Path]:
    """Scan DIR; for each set of `<stem>.pcap<N>` (tcpdump -C rotated parts)
    files sharing a stem, merge them in numeric order via `mergecap` into
    `work_dir/merged_<stem>`. Returns the combined list of plain pcap files
    from DIR plus the merged outputs. Non-pcap files in DIR are ignored."""
    parts_by_stem: dict[str, list[tuple[int, Path]]] = defaultdict(list)
    plain: list[Path] = []
    for f in sorted(directory.iterdir()):
        if not f.is_file():
            continue
        m = _PART_RE.match(f.name)
        if m:
            parts_by_stem[m.group("stem")].append((int(m.group("num")), f))
        elif f.suffix.lower() in _PCAP_EXTS:
            plain.append(f)

    if parts_by_stem and not shutil.which("mergecap"):
        sys.exit("found tcpdump -C parts but `mergecap` is not on PATH "
                 "(it ships with Wireshark)")

    merged: list[Path] = []
    for stem_name, parts in parts_by_stem.items():
        parts.sort(key=lambda t: t[0])
        # Prefix with `merged_` so the output doesn't collide with a same-named
        # unrotated capture in DIR (e.g. voip-lan.pcap alongside voip-lan.pcap0/1
        # — two separate sessions, both need to round-trip through pairing).
        out_path = work_dir / f"merged_{stem_name}"
        names = ", ".join(p.name for _, p in parts)
        print(f"[*] mergecap {len(parts)} part(s) [{names}] → {out_path.name}",
              file=sys.stderr)
        res = subprocess.run(
            ["mergecap", "-w", str(out_path), *(str(p) for _, p in parts)],
            capture_output=True, text=True,
        )
        if res.returncode != 0:
            sys.exit(f"mergecap failed for {stem_name} (exit {res.returncode}):\n"
                     f"  {res.stderr.strip() or '<no stderr>'}")
        merged.append(out_path)

    return plain + merged


def group_files(files: list[Path]) -> list[list[Path]]:
    """Group a pcap file list into LAN+WAN pairs by filename token (see
    `_extract_key`). Files without a clean opposite-side partner run solo with
    a stderr warning."""
    by_key: dict[str, list[tuple[str | None, Path]]] = defaultdict(list)
    unkeyed: list[Path] = []
    for f in files:
        key = _extract_key(f.stem)
        if key is None:
            unkeyed.append(f)
        else:
            by_key[key].append((_extract_side(f.stem), f))

    groups: list[list[Path]] = []
    for key, items in by_key.items():
        lans = [f for s, f in items if s == "lan"]
        wans = [f for s, f in items if s == "wan"]
        if len(lans) == 1 and len(wans) == 1 and len(items) == 2:
            groups.append([lans[0], wans[0]])
            continue
        if len(items) > 1:
            print(f"[!] key {key!r}: {len(items)} files do not form a clean "
                  f"LAN/WAN pair ({[f.name for _, f in items]}) — running each solo",
                  file=sys.stderr)
        for _, f in items:
            groups.append([f])

    for f in unkeyed:
        print(f"[!] {f.name}: no IP / MAC / lan-wan token in filename — running solo",
              file=sys.stderr)
        groups.append([f])

    return groups


def group_label(pcaps: list[Path]) -> str:
    """Best-effort short label for a group: shared pairing key if any, else
    combined stems."""
    keys = {k for k in (_extract_key(p.stem) for p in pcaps) if k}
    if len(keys) == 1:
        return next(iter(keys))
    return "+".join(p.stem for p in pcaps)


# --------------------------------------------------------------------------- #
# cross-pcap GW latency (only when 2+ pcaps observe the same SSRC)            #
# --------------------------------------------------------------------------- #

def gw_tags(c, raw_streams):
    """Gateway checks for a call seen in a LAN and a WAN capture.

    Each direction is matched on SSRC, then packet by packet on (sequence,
    RTP timestamp), so capture windows a sequence cycle apart cannot pair up.
    Loss is counted on the ingress side only between the first and last
    packet both captures saw, so a capture that starts or stops earlier is
    not loss. Latency needs both directions: the two medians each carry the
    clock offset between the capture hosts with opposite signs, so their mean
    is the gateway transit with the offset cancelled (assuming a symmetric
    path). Anything that can't be computed is UNKNOWN(gw:<reason>)."""
    tags, lat, losses, unknown = [], {}, [], []
    for side in ("out", "in"):
        streams = c.get(f"{side}_streams") or ([c[side]] if c[side] else [])
        if not streams:
            unknown.append(f"no-{side}")
            continue
        lost, deltas, unmatched, thin = 0, [], 0, 0
        for s in streams:
            w = _gw_twin(s, side, raw_streams)
            if w is None:
                unmatched += 1
                continue
            ingress, egress = (s, w) if side == "out" else (w, s)
            common = ingress["index"].keys() & egress["index"].keys()
            # Every SSRC needs real overlap of its own: one shared packet
            # says nothing about the rest of that stream.
            if len(common) < max(2, min(MIN_OVERLAP, (len(s["index"]) + 1) // 2)):
                thin += 1
                continue
            order = sorted(ingress["index"], key=ingress["index"].get)
            pos = [i for i, k in enumerate(order) if k in common]
            lost += sum(1 for k in order[pos[0]:pos[-1] + 1] if k not in egress["index"])
            deltas += [egress["index"][k] - ingress["index"][k] for k in common]
        if thin:
            unknown.append(f"{side}-ssrc-no-overlap:{thin}")
        if len(deltas) < MIN_OVERLAP:
            unknown.append(f"no-{side}-match" if unmatched == len(streams)
                           else f"no-{side}-overlap")
            continue
        if unmatched:
            unknown.append(f"{side}-ssrc-unmatched:{unmatched}")
        if lost > 5:
            losses.append(f"{side}={lost}")
        deltas.sort()
        lat[side] = deltas[len(deltas) // 2] * 1000.0
    if losses:
        tags.append(f"GW-LOSS({','.join(losses)})")
    if len(lat) == 2:
        if unknown:
            tags.append(f"UNKNOWN(gw:{'/'.join(unknown)})")
        transit = (lat["out"] + lat["in"]) / 2
        if transit < -5:
            tags.append("UNKNOWN(gw:negative-transit)")
        elif transit > 50:
            tags.append(f"GW-LATENCY({transit:.0f}ms)")
    else:
        tags.append(f"UNKNOWN(gw:{'/'.join(unknown) or 'one-direction'})")
    return tags


def _gw_twin(s, side, raw_streams):
    """The other capture's copy of stream `s`: same SSRC, same far (public)
    endpoint and direction, most packets in common. Matching on the far end
    keeps a call that uses one SSRC both ways from pairing out with in."""
    far = ("dip", "dport") if side == "out" else ("sip", "sport")
    twins = [r for r in raw_streams if r["pcap"] != s["pcap"] and r["ssrc"] == s["ssrc"]
             and all(r[k] == s[k] for k in far)]
    best = max(twins, key=lambda r: len(r["index"].keys() & s["index"].keys()), default=None)
    if best is None or len(best["index"].keys() & s["index"].keys()) == 0:
        return None
    return best


# --------------------------------------------------------------------------- #
# audio extraction + analysis                                                 #
# --------------------------------------------------------------------------- #

def audio_codec(pt):
    """tshark payload-type name -> sox raw type, or None when the codec is not
    G.711 (G.722, G.729, Opus, ...): those payloads are not raw 8 kHz samples,
    so decoding them as mu-law would yield noise and a meaningless verdict."""
    name = pt.lower().replace(" ", "").replace(".", "")
    if "711u" in name or "pcmu" in name:
        return "ul"
    if "711a" in name or "pcma" in name:
        return "al"
    return None


def looks_encrypted(payload: bytes) -> bool:
    """SRTP payload is ciphertext: byte entropy sits at ~8 bits. G.711 speech,
    tones and silence stay well below. Needs >= 2 s of audio to judge."""
    if len(payload) < 16000:
        return False
    counts = [0] * 256
    for b in payload:
        counts[b] += 1
    n = len(payload)
    entropy = -sum(c / n * math.log2(c / n) for c in counts if c)
    return entropy >= 7.95


def _flow_filter(src_ip, src_port, dst_ip, dst_port, pt=None):
    fam = "ipv6" if ":" in src_ip else "ip"
    only_pt = f" and rtp.p_type=={pt}" if pt is not None else ""
    return (f"rtp and {fam}.src=={src_ip} and udp.srcport=={src_port} "
            f"and {fam}.dst=={dst_ip} and udp.dstport=={dst_port}{only_pt}")


AUDIO_FIELDS = ["frame.time_epoch", "rtp.payload", "srtp.enc_payload", "ip.src", "ip.dst",
                "ipv6.src", "ipv6.dst", "udp.srcport", "udp.dstport", "rtp.ssrc"]
AUDIO_MULTI = RTP_MULTI | {"udp.srcport", "udp.dstport"}


def _inner_match(row, src_ip, src_port, dst_ip, dst_port, ssrcs):
    """True when the packet's innermost addresses and ports, and its SSRC,
    are the ones the packet metrics used for this leg. A display filter
    alone also matches a tunnel's outer header."""
    v4s, v4d, v6s, v6d, sp, dp = (values(row[i]) for i in range(3, 9))
    if (v4s or v4d) and (v6s or v6d):
        return False
    src, dst = (v4s, v4d) if v4s else (v6s, v6d)
    if not (src and dst and sp and dp):
        return False
    return (src[-1] == src_ip and dst[-1] == dst_ip and sp[-1] == str(src_port)
            and dp[-1] == str(dst_port)
            and (ssrcs is None or row[9].lower() in ssrcs))


def extract_audio(pcap, src_ip, src_port, dst_ip, dst_port, out_wav, t0, t1,
                  codec="ul", pt=None, ssrcs=None):
    """Write one direction's G.711 audio to `out_wav`. Returns "OK" or the
    reason the audio can't be checked: "extract-failed" (no packets matched
    the flow), "encrypted" (tshark decoded SRTP), "encrypted?" (payload bytes
    look like ciphertext), "no-payload", "sox-failed". None of these reads
    as a silent direction. Only packets of payload type `pt` are decoded, only
    those whose innermost endpoints (and SSRC, when `ssrcs` is given) are the
    leg's own, and a failed tshark pass is "extract-failed", not the end of
    the run."""
    try:
        rows = tshark_fields(pcap, AUDIO_FIELDS,
                             display_filter=_flow_filter(src_ip, src_port, dst_ip, dst_port,
                                                         pt),
                             extra_opts=RTP_OPTS, multi=AUDIO_MULTI, fatal=False)
    except TsharkError as e:
        print(f"[!] {e}", file=sys.stderr)
        return "extract-failed"
    rows = [r[:3] for r in rows if _inner_match(r, src_ip, src_port, dst_ip, dst_port, ssrcs)]
    if not rows:
        return "extract-failed"
    silence = 0xFF if codec == "ul" else 0xD5
    buf = bytearray([silence] * int((t1 - t0) * SR))
    sample = bytearray()
    n_pkts = enc = 0
    for t_str, p_hex, e_hex in rows:
        if e_hex.strip():
            enc += 1
            continue
        p_hex = p_hex.replace(":", "").strip()
        if not p_hex:
            continue
        try:
            t = float(t_str)
            payload = bytes.fromhex(p_hex)
        except ValueError:
            continue
        if len(sample) < 64000:
            sample += payload
        pos = int((t - t0) * SR)
        if 0 <= pos < len(buf):
            end = min(pos + len(payload), len(buf))
            buf[pos:end] = payload[:end - pos]
            n_pkts += 1
    if enc:
        return "encrypted"
    if n_pkts == 0:
        return "no-payload"
    if looks_encrypted(bytes(sample)):
        return "encrypted?"
    # The raw temp file holds call audio: keep it inside the private outdir
    # and remove it even when sox fails.
    with tempfile.NamedTemporaryFile(suffix=f".{codec}", dir=out_wav.parent,
                                     delete=False) as raw:
        raw.write(bytes(buf))
        raw_path = Path(raw.name)
    try:
        res = subprocess.run(
            ["sox", "-t", codec, "-r", "8000", "-c", "1", str(raw_path),
             "-e", "signed-integer", "-b", "16", str(out_wav)],
            capture_output=True, text=True, stdin=subprocess.DEVNULL,
        )
    finally:
        raw_path.unlink(missing_ok=True)
    if res.returncode != 0:
        out_wav.unlink(missing_ok=True)
        print(f"[!] sox failed on {out_wav.name} (exit {res.returncode}): "
              f"{res.stderr.strip()[:200] or '<no stderr>'}", file=sys.stderr)
        return "sox-failed"
    return "OK"


def prepare_outdir(requested, stem):
    """Directory for this run's call audio: always a fresh private mkdtemp
    (mode 0700). Default under the system temp dir; with --outdir, a new
    run-<time>-<random> subdirectory of it, so a reused --outdir never has
    earlier files overwritten or deleted."""
    if requested is None:
        safe = re.sub(r"[^\w.+-]", "_", stem)[:60]
        return Path(tempfile.mkdtemp(prefix=f"voip_triage_{safe}_"))
    requested.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = time.strftime("%Y%m%dT%H%M%S")
    return Path(tempfile.mkdtemp(prefix=f"run-{stamp}-", dir=requested))


def sox_stats(wav):
    if not wav.exists():
        return None
    res = subprocess.run(["sox", str(wav), "-n", "stats"],
                         capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if res.returncode != 0:
        return None
    text = res.stderr

    def grab(key):
        m = re.search(rf"^\s*{re.escape(key)}\s+(\S+)", text, re.M)
        if not m:
            return None
        try:
            return float(m.group(1))
        except ValueError:
            return None

    stats = {
        "rms_db":        grab("RMS lev dB"),
        "rms_trough_db": grab("RMS Tr dB"),
        "max_level":     grab("Max level"),
        "flat_factor":   grab("Flat factor"),
        "length_s":      grab("Length s"),
    }
    # A stats run that printed no level or length was not an analysis.
    if any(stats[k] is None for k in ("rms_db", "max_level", "length_s")):
        return None
    return stats


def classify_audio(stats):
    if not stats or stats["length_s"] is None or stats["length_s"] < 1.0:
        return "NO-DATA"
    rms = stats["rms_db"]
    maxlvl = abs(stats["max_level"] or 0)
    flat = stats["flat_factor"] or 0
    if rms is None or rms < -45 or maxlvl < 0.05:
        return "SILENT"
    if flat >= 5.0:
        return "TONE"
    if -50 <= rms <= -15 and maxlvl >= 0.1 and flat < 3.0:
        return "SPEECH"
    return "MIXED"


# --------------------------------------------------------------------------- #
# diagnostics — independent checks that produce labels                        #
# --------------------------------------------------------------------------- #

def loss_pct(stream):
    if not stream:
        return 0.0
    lost = max(stream["lost"], 0)   # negative Lost == duplicates, not loss
    total = stream["pkts"] + lost
    return (lost / total * 100) if total else 0.0


def diagnose(c):
    out, inn = c["out"], c["in"]
    oc, ic = c["out_class"], c["in_class"]
    issues = []

    # --- direction / coverage ---
    if c["no_out_audio"] and c["no_in_audio"]:
        issues.append("NO-AUDIO")
    elif c["no_out_audio"] or c["no_in_audio"]:
        issues.append("ONE-WAY")
    elif {oc, ic} == {"SILENT"}:
        issues.append("DEAD-CALL")
    elif "SILENT" in (oc, ic) and "SPEECH" in (oc, ic):
        issues.append("ONE-WAY")
    elif "TONE" in (oc, ic) and "SPEECH" not in (oc, ic):
        issues.append("EARLY-MEDIA-STUCK")

    # Every SSRC in each direction counts, not only the largest: a short
    # replacement stream with heavy loss must not hide behind a clean one.
    all_s = ((c.get("out_streams") or ([out] if out else []))
             + (c.get("in_streams") or ([inn] if inn else [])))
    unsure = []

    # --- packet loss ---
    worst_loss = max((loss_pct(s) for s in all_s), default=0.0)
    if worst_loss > 1.0:
        issues.append(f"PACKET-LOSS({worst_loss:.1f}%)")

    # --- jitter / inter-packet delay ---
    # Trigger on SUSTAINED jitter (mean) or EXTREME outliers (max delta).
    # Phone jitter buffers normally absorb up to ~60 ms; max-delta around
    # 100-200ms is just one bad packet and is usually inaudible.
    # Jitter is RFC 3550 interarrival jitter; a long stall is GAP, kept apart
    # so one outage doesn't read as sustained jitter.
    known = [s for s in all_s if s.get("mean_jitter") is not None]
    mean_j = max((s["mean_jitter"] for s in known), default=0.0)
    max_j = max((s.get("max_jitter") or s["mean_jitter"] for s in known), default=0.0)
    if mean_j > 20:
        issues.append(f"HIGH-JITTER(mean={mean_j:.0f}ms,max={max_j:.0f}ms)")
    gap = max((s.get("gap_ms", 0.0) for s in all_s), default=0.0)
    if gap > 500:
        issues.append(f"GAP({gap:.0f}ms)")
    if len(known) < len(all_s):
        unsure.append("UNKNOWN(jitter:clock-rate)")

    # NOTE: Audio-window-based "choppy" / "dropout" detection is intentionally
    # not implemented. Telephone conversations are half-duplex by nature — the
    # listening party is silent 50-80% of the time during normal turn-taking,
    # which makes window-RMS thresholds produce constant false positives.
    # PACKET-LOSS and HIGH-JITTER below are the reliable indicators for the
    # network conditions that cause user-perceived choppy/robotic audio.

    # --- robotic-voice risk (jitter + loss combo triggers PLC concealment) ---
    if mean_j > 10 and worst_loss > 0.5:
        issues.append("ROBOTIC-RISK")

    # --- low volume ---
    for side, cls, st in (("out", oc, c.get("out_stats")), ("in", ic, c.get("in_stats"))):
        if cls == "SPEECH" and st and st["rms_db"] is not None and st["rms_db"] < -40:
            issues.append(f"LOW-VOLUME({side})")

    # --- short call / premature drop ---
    if c["duration"] < 5:
        issues.append("SHORT-CALL")
    if out and inn:
        # last packet of ANY SSRC per direction, so an SSRC change mid-call
        # (hold/resume, re-INVITE) does not read as one side ending early
        end_skew = abs((c.get("out_end") or out["end"]) - (c.get("in_end") or inn["end"]))
        if end_skew > 5 and not (c["no_out_audio"] or c["no_in_audio"]):
            issues.append(f"PREMATURE-END({end_skew:.0f}s)")

    # --- packet-count imbalance across both directions ---
    # Aggregates ALL SSRCs per direction (covers hold/resume/codec
    # renegotiation that ship as multiple SSRCs on the same 4-tuple). Catches
    # the case where one direction quietly drops a large share of packets but
    # the surviving audio still classifies as SPEECH — PACKET-LOSS only fires
    # on RTP-marked lost-seqs, not on "the stream just stopped".
    out_tot = c.get("out_total_pkts", 0)
    in_tot = c.get("in_total_pkts", 0)
    if out_tot > 0 and in_tot > 0:
        big, small = max(out_tot, in_tot), min(out_tot, in_tot)
        imbalance = (big - small) * 100 // big
        if imbalance >= 25:
            issues.append(f"IMBALANCE({imbalance}%)")

    # --- cross-pcap GW metrics (computed by gw_tags) ---
    for tag in c.get("gw_tags", []):
        (unsure if tag.startswith("UNKNOWN") else issues).append(tag)

    notes = c.get("audio_notes")
    if notes:
        issues.append(f"AUDIO-UNCHECKED({'/'.join(sorted(set(notes)))})")

    return issues + unsure


# --------------------------------------------------------------------------- #
# main                                                                        #
# --------------------------------------------------------------------------- #

def triage_group(group_pcaps: list[Path], args: argparse.Namespace,
                 outdir: Path, ind: "Indicator",
                 summary: dict[str, int],
                 group_header: str | None = None,
                 summary_skipped: list[int] | None = None,
                 call_seq: list[int] | None = None) -> int:
    """Run the full triage pipeline on one group (1 pcap = solo, 2 = LAN+WAN
    pair). Emits per-call rows via `ind`, counts each printed verdict into
    `summary`, returns number of calls evaluated. Calls under --min-packets
    are counted into `summary_skipped[0]`. `call_seq[0]` numbers calls across
    every group of the run, so WAV names never repeat within it."""
    if summary_skipped is None:
        summary_skipped = [0]
    if call_seq is None:
        call_seq = [0]
    raw_streams = []
    for p in group_pcaps:
        ind.set_status(f"parsing {p.name}")
        raw_streams.extend(parse_streams(p))
    streams, _by_ssrc = dedupe_by_ssrc(raw_streams)
    calls = pair_calls(streams)

    n_evaluated = 0
    total = len(calls)
    for i, (key, c) in enumerate(
            sorted(calls.items(), key=lambda kv: min(kv[1]["starts"])), 1):
        priv_ip, priv_port, pub_ip, pub_port = key
        out, inn = c["out"], c["in"]
        out_pkts = out["pkts"] if out else 0
        in_pkts = inn["pkts"] if inn else 0
        if max(out_pkts, in_pkts) < args.min_packets:
            summary_skipped[0] += 1
            continue
        if n_evaluated == 0 and group_header:
            ind.emit("")
            ind.emit(group_header)
        n_evaluated += 1

        # All times are epoch seconds, so legs from two captures share a base.
        t0, t1 = min(c["starts"]), max(c["ends"])
        c["duration"] = t1 - t0

        ind.set_status(f"call {i}/{total}: {priv_ip}:{priv_port} — extracting audio")
        # One name per call: two calls reusing a phone IP and port must not
        # overwrite each other's audio.
        call_seq[0] += 1
        stem = re.sub(r"[^\w.-]", "_", f"call{call_seq[0]:03d}_{priv_ip}_{priv_port}")
        wavs = {"out": outdir / f"{stem}_OUT.wav", "in": outdir / f"{stem}_IN.wav"}

        c["audio_notes"] = []
        directions = (("out", out, (priv_ip, priv_port, pub_ip, pub_port)),
                      ("in", inn, (pub_ip, pub_port, priv_ip, priv_port)))
        for side, stream, ends in directions:
            c[f"{side}_stats"] = None
            c[f"{side}_class"] = "NO-DATA"
            c[f"no_{side}_audio"] = stream is None or stream["pkts"] == 0
            if c[f"no_{side}_audio"]:
                continue
            codec = audio_codec(stream["pt"])
            leg_pts = set().union(*(s["pt_names"] for s in c[f"{side}_streams"])) - NON_AUDIO
            if args.audio_off:
                reason = args.audio_off
            elif len(leg_pts) > 1:
                reason = "codec-change"
            elif codec is None:
                reason = stream["pt"].replace(" ", "_")
            else:
                ssrcs = {s["ssrc"].lower() for s in c[f"{side}_streams"]
                         if s["pcap"] == stream["pcap"]}
                status = extract_audio(stream["pcap"], *ends, wavs[side], t0, t1, codec,
                                       stream["pt_num"], ssrcs)
                reason = None if status == "OK" else status
            if reason is None:
                ind.set_status(f"call {i}/{total}: {priv_ip}:{priv_port} — classifying audio")
                stats = sox_stats(wavs[side])
                cls = classify_audio(stats)
                if stats is None:
                    reason = "stats-failed"
                elif cls == "NO-DATA":
                    reason = "too-short"
                else:
                    c[f"{side}_stats"], c[f"{side}_class"] = stats, cls
            if reason:
                c[f"{side}_class"] = "UNCHECKED"
                c["audio_notes"].append(reason)

        if len(group_pcaps) >= 2:
            c["gw_tags"] = gw_tags(c, raw_streams)

        issues = diagnose(c)
        verdict_str = ",".join(issues) if issues else "GOOD"
        summary[verdict_str] += 1

        all_s = c["out_streams"] + c["in_streams"]
        worst_loss = max(loss_pct(s) for s in all_s)
        max_delta = max(s["max_delta"] for s in all_s)
        known = [s["mean_jitter"] for s in all_s if s["mean_jitter"] is not None]
        jit = f"{max(known):>5.1f}" if len(known) == len(all_s) else f"{'?':>5}"
        rms_o = (c["out_stats"]["rms_db"] if c["out_stats"] else 0)
        rms_i = (c["in_stats"]["rms_db"] if c["in_stats"] else 0)

        ind.emit(
            f"{priv_ip+':'+str(priv_port):>22} "
            f"{pub_ip+':'+str(pub_port):>22} "
            f"{c['duration']:>5.0f} "
            f"{worst_loss:>5.2f} "
            f"{max_delta:>6.1f} "
            f"{jit} "
            f"{rms_o:>5.1f} {rms_i:>5.1f}  "
            f"{verdict_str}"
        )

        if not args.keep_wavs and verdict_str == "GOOD":
            for w in wavs.values():
                w.unlink(missing_ok=True)

    return n_evaluated


def main() -> None:
    ap = argparse.ArgumentParser(
        description="VoIP pcap triage — detect common call-quality complaints.")
    ap.add_argument("pcaps", type=Path, nargs="*",
                    help="one or more pcap files (cross-pcap diagnostics activate "
                         "automatically when 2+ pcaps share an SSRC). Mutually "
                         "exclusive with --dir.")
    ap.add_argument("-d", "--dir", type=Path, default=None,
                    help="batch a directory of pcap/pcapng/cap files; LAN+WAN "
                         "pairs are auto-detected by matching IP or MAC token in "
                         "filename plus a `lan`/`wan` substring. Files that don't "
                         "form a clean pair run solo with a warning.")
    ap.add_argument("--outdir", type=Path, default=None)
    ap.add_argument("--min-packets", type=int, default=1000,
                    help="skip calls where BOTH directions have fewer pkts "
                         "(default 1000 ≈ 20s of G.711). Skipped calls are counted "
                         "in the summary; use 50 to include short/failed calls")
    ap.add_argument("--keep-wavs", action="store_true",
                    help="keep extracted WAVs for human verification")
    ap.add_argument("--no-audio", action="store_true",
                    help="skip audio extraction (no call audio written to disk); "
                         "silence-based checks are then reported as AUDIO-UNCHECKED")
    ap.add_argument("--wave", action="store_true",
                    help="show scrolling sine-wave indicator (local TTY only)")
    args = ap.parse_args()

    if bool(args.pcaps) == bool(args.dir):
        sys.exit("supply either pcap file(s) or --dir DIR (not both, not neither)")
    if not shutil.which("tshark"):
        sys.exit("tshark not on PATH")
    args.audio_off = None
    if args.no_audio:
        args.audio_off = "disabled"
    elif not shutil.which("sox"):
        args.audio_off = "no-sox"
        print("[!] sox not on PATH: audio is NOT analysed, so silence-based ONE-WAY, "
              "DEAD-CALL, EARLY-MEDIA-STUCK and LOW-VOLUME cannot fire. Calls are "
              "tagged AUDIO-UNCHECKED(no-sox). Install sox to enable them.",
              file=sys.stderr)

    merge_work_dir: Path | None = None
    made_dirs: list[Path] = []      # removed again at exit if left empty
    if args.outdir is not None and not args.outdir.exists():
        made_dirs.append(args.outdir)
    if args.dir:
        if not args.dir.is_dir():
            sys.exit(f"not a directory: {args.dir}")
        merge_work_dir = Path(tempfile.mkdtemp(prefix="voip_triage_merge_"))
        files = merge_capture_parts(args.dir, merge_work_dir)
        if not files:
            shutil.rmtree(merge_work_dir, ignore_errors=True)
            sys.exit(f"no pcap/pcapng/cap files (or tcpdump -C parts) in {args.dir}")
        groups = group_files(files)
        base_outdir = prepare_outdir(args.outdir, args.dir.name)
        made_dirs.append(base_outdir)
    else:
        for p in args.pcaps:
            if not p.is_file():
                sys.exit(f"pcap not readable: {p}")
        groups = [args.pcaps]
        stem = "+".join(p.stem for p in args.pcaps)
        base_outdir = prepare_outdir(args.outdir, stem)
        made_dirs.append(base_outdir)
    ind = Indicator(enabled=args.wave)

    if args.dir:
        print(f"[*] Directory: {args.dir} → {len(groups)} group(s) "
              f"({sum(1 for g in groups if len(g) == 2)} paired LAN/WAN, "
              f"{sum(1 for g in groups if len(g) == 1)} solo)", file=sys.stderr)
    else:
        print(f"[*] Pcaps: {', '.join(str(p) for p in args.pcaps)}", file=sys.stderr)

    hdr = (f"{'phone':>22} {'fv':>22} "
           f"{'dur':>5} {'loss%':>5} {'maxΔms':>6} {'jitms':>5} "
           f"{'rmsO':>5} {'rmsI':>5}  diagnoses")

    summary: dict[str, int] = defaultdict(int)
    skipped = [0]
    call_seq = [0]
    n_evaluated_total = 0
    ind.start("starting")
    header_emitted = False
    try:
        for gi, group_pcaps in enumerate(groups, 1):
            label = group_label(group_pcaps)
            files_str = ", ".join(p.name for p in group_pcaps)
            ind.set_status(f"group {gi}/{len(groups)}: {label}")

            # Lazy: the column header (and per-group header in dir-mode) only
            # emit when the group is about to print a real row, so groups that
            # filter to nothing don't spam the output.
            group_header = (f"=== group {gi}/{len(groups)}: {label}  ({files_str}) ==="
                            if len(groups) > 1 else None)
            if not header_emitted:
                # column header gets prepended to the first group that emits rows
                first_group_header = (hdr + "\n" + "-" * len(hdr))
                if group_header:
                    group_header = first_group_header + "\n" + group_header
                else:
                    group_header = first_group_header

            # The group number keeps two groups with one label (phone.pcap,
            # phone.pcapng) out of each other's folder.
            safe_label = re.sub(r"[^\w.+-]", "_", label)
            group_outdir = (base_outdir / f"g{gi:02d}_{safe_label}") if args.dir else base_outdir
            if not group_outdir.exists():
                group_outdir.mkdir(parents=True, mode=0o700)
                made_dirs.append(group_outdir)

            n_eval = triage_group(group_pcaps, args, group_outdir, ind,
                                  summary, group_header=group_header,
                                  summary_skipped=skipped, call_seq=call_seq)
            if n_eval > 0:
                header_emitted = True
            n_evaluated_total += n_eval
    finally:
        ind.stop()
        # Remove only directories this run created, and only when empty: a
        # user's --outdir and anything already in it stay untouched.
        for d in reversed(made_dirs):
            if d.is_dir() and not any(d.iterdir()):
                d.rmdir()
        if merge_work_dir is not None:
            shutil.rmtree(merge_work_dir, ignore_errors=True)
    base_empty = not base_outdir.is_dir() or not any(base_outdir.iterdir())

    print()
    print_footer(summary, "call", f"=== {n_evaluated_total} call(s) ≥{args.min_packets} "
                 f"pkts/dir across {len(groups)} group(s) ===")
    if skipped[0]:
        print(f"  {skipped[0]} call(s) below --min-packets={args.min_packets} NOT analysed "
              f"(short or failed calls; lower --min-packets to include them)")
    if n_evaluated_total == 0:
        print(f"\n[*] No calls met --min-packets={args.min_packets}. "
              f"Lower it (e.g. --min-packets 50) for short test captures.",
              file=sys.stderr)
    elif base_empty:
        # Nothing on disk: audio was off, or every call was GOOD (auto-unlinked).
        if args.audio_off:
            why = f"audio not extracted ({args.audio_off})"
        elif summary.get("GOOD"):
            why = "GOOD calls' audio is deleted; --keep-wavs keeps it"
        else:
            why = "no call audio could be extracted (see the AUDIO-UNCHECKED reasons)"
        print(f"\n[*] No WAVs preserved: {why}.", file=sys.stderr)
    elif args.keep_wavs:
        print(f"\n[*] All WAVs preserved in {base_outdir}", file=sys.stderr)
    else:
        print(f"\n[*] Non-GOOD WAVs (call audio: delete when done) preserved in "
              f"{base_outdir}",
              file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.stderr.write("\x1b[?25h")
        sys.exit(130)
