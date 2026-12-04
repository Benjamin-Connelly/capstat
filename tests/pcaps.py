"""Stdlib pcap/packet builder for tests.

No pip dependencies (matches the suite's no-install rule) — we assemble raw
Ethernet/IPv4/TCP frames and a classic-format pcap by hand. Checksums are left
zero: tshark's checksum validation is off by default and none of the TCP
expert analysis (retransmission, dup-ack, zero-window, …) depends on them.
"""
import ipaddress
import struct
from pathlib import Path

SYN, ACK, PSH, RST, FIN = 0x02, 0x10, 0x08, 0x04, 0x01

C_MAC = b"\x02\x00\x00\x00\x00\x01"
S_MAC = b"\x02\x00\x00\x00\x00\x02"


def _ether(dst: bytes, src: bytes, payload: bytes) -> bytes:
    return dst + src + b"\x08\x00" + payload


def _ipv4(src: bytes, dst: bytes, payload: bytes, proto: int = 6) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0,
                      0x4000, 64, proto, 0, src, dst)
    return hdr + payload


def _tcp(sport: int, dport: int, seq: int, ack: int, flags: int,
         window: int = 65535, payload: bytes = b"") -> bytes:
    hdr = struct.pack("!HHLLBBHHH", sport, dport, seq, ack, 5 << 4, flags,
                      window, 0, 0)
    return hdr + payload


class FlowBuilder:
    """Accumulates frames for a single client↔server TCP flow."""

    def __init__(self, client_ip="10.0.0.1", server_ip="10.0.0.2",
                 cport=50000, sport=80):
        self.cip = bytes(int(o) for o in client_ip.split("."))
        self.sip = bytes(int(o) for o in server_ip.split("."))
        self.cport = cport
        self.sport = sport
        self.frames: list[tuple[float, bytes]] = []
        self.t = 0.0

    def _add(self, frame: bytes, dt: float) -> None:
        self.t += dt
        self.frames.append((self.t, frame))

    def c2s(self, seq, ack, flags, payload=b"", window=65535, dt=0.001):
        self._add(_ether(S_MAC, C_MAC,
                         _ipv4(self.cip, self.sip,
                               _tcp(self.cport, self.sport, seq, ack, flags,
                                    window, payload))), dt)
        return self

    def s2c(self, seq, ack, flags, payload=b"", window=65535, dt=0.001):
        self._add(_ether(C_MAC, S_MAC,
                         _ipv4(self.sip, self.cip,
                               _tcp(self.sport, self.cport, seq, ack, flags,
                                    window, payload))), dt)
        return self

    def handshake(self, syn_dt=0.001, synack_dt=0.001):
        """Standard 3-way handshake. Returns self for chaining."""
        self.c2s(0, 0, SYN, dt=syn_dt)
        self.s2c(0, 1, SYN | ACK, dt=synack_dt)
        self.c2s(1, 1, ACK)
        return self


def _udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def _dns_name(name: str) -> bytes:
    out = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p)
    return out + b"\x00"


def dns_message(txn: int, flags: int, qname: str, qtype: int = 1,
                answers: list[tuple[int, str]] | None = None,
                question: bool = True) -> bytes:
    """Build a wire-format DNS message. `answers` is a list of (ttl, ipv4).
    `question=False` omits the question section (a FORMERR reply may)."""
    answers = answers or []
    msg = struct.pack("!HHHHHH", txn, flags, int(question), len(answers), 0, 0)
    if question:
        msg += _dns_name(qname) + struct.pack("!HH", qtype, 1)
    for ttl, ip in answers:
        rdata = bytes(int(o) for o in ip.split("."))
        msg += struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4) + rdata
    return msg


# DNS header flag bits
QR = 0x8000
TC = 0x0200
RD = 0x0100
RA = 0x0080


class DnsBuilder:
    """Accumulates DNS query/response frames between a client and a resolver."""

    def __init__(self, client_ip="10.0.0.5", resolver_ip="10.0.0.53",
                 cport=40000):
        self.cip = bytes(int(o) for o in client_ip.split("."))
        self.rip = bytes(int(o) for o in resolver_ip.split("."))
        self.cport = cport
        self.frames: list[tuple[float, bytes]] = []
        self.t = 0.0

    def _add(self, frame: bytes, dt: float) -> None:
        self.t += dt
        self.frames.append((self.t, frame))

    def query(self, txn, qname, rd=True, dt=0.001):
        flags = RD if rd else 0
        msg = dns_message(txn, flags, qname)
        self._add(_ether(S_MAC, C_MAC,
                         _ipv4(self.cip, self.rip,
                               _udp(self.cport, 53, msg), proto=17)), dt)
        return self

    def response(self, txn, qname, rcode=0, ra=True, tc=False, rd=True,
                 answers=None, dt=0.001):
        flags = QR | (RD if rd else 0) | (RA if ra else 0) | (TC if tc else 0)
        flags |= (rcode & 0xF)
        msg = dns_message(txn, flags, qname, answers=answers)
        self._add(_ether(C_MAC, S_MAC,
                         _ipv4(self.rip, self.cip,
                               _udp(53, self.cport, msg), proto=17)), dt)
        return self


def write_pcap(path: Path, *flows) -> Path:
    """Merge all flows' frames in timestamp order into one classic pcap."""
    frames: list[tuple[float, bytes]] = []
    for fl in flows:
        frames.extend(fl.frames)
    frames.sort(key=lambda tf: tf[0])
    with open(path, "wb") as f:
        f.write(struct.pack("!IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for ts, fr in frames:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            if usec == 1_000_000:          # rounding must carry into seconds
                sec, usec = sec + 1, 0
            f.write(struct.pack("!IIII", sec, usec, len(fr), len(fr)))
            f.write(fr)
    return path


# --------------------------------------------------------------------------- #
# RTP (voip-triage)                                                           #
# --------------------------------------------------------------------------- #

PT_PCMU, PT_PCMA, PT_G729 = 0, 8, 18


def _ip_bytes(ip: str) -> bytes:
    return ipaddress.ip_address(ip).packed


def ip_frame(src: str, dst: str, l4: bytes, proto: int) -> bytes:
    """Ethernet frame carrying IPv4 or IPv6 (picked from the address)."""
    s, d = _ip_bytes(src), _ip_bytes(dst)
    if len(s) == 4:
        return _ether(S_MAC, C_MAC, _ipv4(s, d, l4, proto=proto))
    v6 = struct.pack("!IHBB", 0x60000000, len(l4), proto, 64) + s + d + l4
    return S_MAC + C_MAC + b"\x86\xdd" + v6


def udp_frame(src: str, sport: int, dst: str, dport: int, payload: bytes) -> bytes:
    return ip_frame(src, dst, _udp(sport, dport, payload), 17)


def ulaw_encode(sample: int) -> int:
    """16-bit linear PCM sample -> G.711 mu-law byte (ITU-T G.711)."""
    bias, clip = 0x84, 32635
    sign = 0x80 if sample < 0 else 0
    sample = min(abs(sample), clip) + bias
    exponent = 7
    for exp in range(7, -1, -1):
        if sample & (0x4000 >> (7 - exp)):
            exponent = exp
            break
    mantissa = (sample >> (exponent + 3)) & 0x0F
    return ~(sign | (exponent << 4) | mantissa) & 0xFF


def ulaw_tone(n_bytes: int, start: int = 0, amp: int = 8000, hz: float = 440.0) -> bytes:
    import math
    return bytes(ulaw_encode(int(amp * math.sin(2 * math.pi * hz * (start + i) / 8000)))
                 for i in range(n_bytes))


ULAW_SILENCE = b"\xff" * 160


class RtpStream:
    """One RTP direction (src -> dst) of 20 ms packets. `payload_fn(i)` returns
    the payload for packet i; `drop` skips sequence indexes (loss), `dup`
    repeats them (duplicates), `gap_after` maps index -> extra seconds of
    silence before the next packet (jitter / stalls)."""

    def __init__(self, src_ip, sport, dst_ip, dport, ssrc, pt=PT_PCMU):
        self.src, self.dst = src_ip, dst_ip
        self.sport, self.dport, self.ssrc, self.pt = sport, dport, ssrc, pt
        self.frames: list[tuple[float, bytes]] = []

    def packet(self, t, seq, ts, payload):
        rtp = struct.pack("!BBHII", 0x80, self.pt, seq & 0xFFFF,
                          ts & 0xFFFFFFFF, self.ssrc) + payload
        self.frames.append((t, udp_frame(self.src, self.sport, self.dst,
                                         self.dport, rtp)))
        return self

    def run(self, n, *, start=0.0, seq0=1000, payload_fn=None, drop=(),
            dup=(), gap_after=None, ptime=0.02, ts0=0, ts_follows_time=False):
        """`ts0` offsets the RTP timestamp (wrap tests). `ts_follows_time`
        advances the timestamp with wall time, so a gap is a sender pause
        (silence suppression, hold) rather than a network stall."""
        payload_fn = payload_fn or (lambda i: ulaw_tone(160, 160 * i))
        gap_after = gap_after or {}
        t = start
        for i in range(n):
            ts = ts0 + (round((t - start) * 8000) if ts_follows_time else 160 * i)
            if i not in drop:
                self.packet(t, seq0 + i, ts, payload_fn(i))
                if i in dup:
                    self.packet(t + 0.0001, seq0 + i, ts, payload_fn(i))
            t += ptime + gap_after.get(i, 0.0)
        return self


def dtmf_event(stream, t, seq, ts, *, event=5, packets=6, end_repeats=3, ptime=0.02):
    """One RFC 4733 telephone-event on `stream` (its `pt` must be the event
    type). The event keeps its start timestamp throughout; the end packet is
    sent `end_repeats` times with one sequence number, as RFC 4733 §2.5.1.4
    requires. Returns the next free sequence number."""
    for i in range(packets):
        end = i == packets - 1
        payload = struct.pack("!BBH", event, (0x80 if end else 0) | 10, 160 * (i + 1))
        for _ in range(end_repeats if end else 1):
            stream.packet(t + i * ptime, seq + i, ts, payload)
    return seq + packets
