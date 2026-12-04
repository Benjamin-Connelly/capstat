"""CLI-level fixtures for the wrong verdicts the Codex review of main found.

Each test runs a tool end to end on a synthetic capture and asserts the row
it prints, the footer and the exit status. Principle under test: the tools
never print GOOD when they can't tell, and the footer is derived from the
per-row verdicts.
"""

import os
import shutil
import struct
import subprocess
import sys

import pytest
from conftest import ROOT, load_cli
from pcaps import (
    ACK,
    FIN,
    PSH,
    QR,
    RA,
    RD,
    RST,
    SYN,
    TC,
    DnsBuilder,
    FlowBuilder,
    RtpStream,
    dns_message,
    udp_frame,
    ulaw_tone,
    write_pcap,
)

import _common

pytestmark = pytest.mark.skipif(not shutil.which("tshark"), reason="needs tshark")

PHONE, FAR, FAR2, GW = "10.0.0.10", "93.184.216.34", "93.184.216.35", "93.184.216.10"
CLIENT = "10.0.0.5"

FAKE_SOX = """#!{py}
import os, sys
mode = os.environ.get("FAKE_SOX", "ok")
args = sys.argv[1:]
if "stats" in args:
    if mode == "fail-stats":
        sys.stderr.write("sox FAIL stats: boom\\n")
        sys.exit(2)
    sys.stderr.write("RMS lev dB -25.00\\nRMS Tr dB -60.00\\nMax level 0.500000\\n"
                     "Flat factor 0.00\\nLength s 6.000\\n")
    sys.exit(0)
if mode == "fail-convert":
    sys.exit(2)
open(args[-1], "wb").write(b"RIFF")
"""


def _bindir(tmp_path, sox):
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    for tool in ("tshark", "mergecap"):
        if not (bindir / tool).exists():
            (bindir / tool).symlink_to(shutil.which(tool))
    if sox and not (bindir / "sox").exists():
        (bindir / "sox").write_text(FAKE_SOX.format(py=sys.executable))
        (bindir / "sox").chmod(0o755)
    return bindir


def run_cli(tmp_path, tool, *args, sox=False, env=None):
    e = dict(os.environ, PATH=str(_bindir(tmp_path, sox)), **(env or {}))
    return subprocess.run(
        [sys.executable, str(ROOT / tool), *map(str, args)],
        capture_output=True,
        text=True,
        env=e,
        cwd=tmp_path,
    )


def rows(res):
    """Data rows: indented, an endpoint in the first column."""
    out = []
    for ln in res.stdout.splitlines():
        if (
            ln[:1] == " "
            and ln.split()
            and ":" in ln.split()[0]
            or (ln[:1] == " " and ln.split() and ln.split()[0].count(".") == 3)
        ):
            out.append(ln)
    return out


def only_verdict(res):
    r = rows(res)
    assert len(r) == 1, res.stdout + res.stderr
    return r[0].split()[-1]


def footer(res):
    return next(ln for ln in res.stdout.splitlines() if ln.startswith("=== ") and "GOOD" in ln)


# --------------------------------------------------------------------------- #
# VoIP                                                                        #
# --------------------------------------------------------------------------- #


def _call(tmp_path, name="call.pcap", n=300, out_kw=None, in_kw=None, phone=PHONE, far=FAR, pt=0):
    out = RtpStream(phone, 20000, far, 30000, 0x1111, pt=pt).run(n, **(out_kw or {}))
    inn = RtpStream(far, 30000, phone, 20000, 0x2222, pt=pt).run(n, **(in_kw or {}))
    return write_pcap(tmp_path / name, out, inn)


def voip(tmp_path, *args, sox=False, env=None):
    return run_cli(tmp_path, "voip-triage.py", *args, "--min-packets", "50", sox=sox, env=env)


class _Frames:
    def __init__(self):
        self.frames = []


def _sip(frames, t, src, dst, first_line, sdp):
    body = sdp.replace("\n", "\r\n")
    msg = (
        f"{first_line}\r\nVia: SIP/2.0/UDP {src}:5060;branch=z9hG4bK1\r\n"
        f"From: <sip:a@{PHONE}>;tag=1\r\nTo: <sip:b@{FAR}>;tag=2\r\n"
        f"Call-ID: c1@{PHONE}\r\nCSeq: 1 INVITE\r\nContact: <sip:a@{src}>\r\n"
        f"Content-Type: application/sdp\r\nContent-Length: {len(body)}\r\n\r\n{body}"
    )
    frames.frames.append((t, udp_frame(src, 5060, dst, 5060, msg.encode())))


def _sdp(ip, port, profile, extra=""):
    return (
        f"v=0\no=- 1 1 IN IP4 {ip}\ns=-\nc=IN IP4 {ip}\nt=0 0\n"
        f"m=audio {port} {profile} 0\na=rtpmap:0 PCMU/8000\n{extra}"
    )


def test_srtp_call_is_encrypted_not_no_audio(tmp_path):
    crypto = "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\n"
    sip = _Frames()
    _sip(
        sip, 0.0, PHONE, FAR, f"INVITE sip:b@{FAR} SIP/2.0", _sdp(PHONE, 20000, "RTP/SAVP", crypto)
    )
    _sip(sip, 0.01, FAR, PHONE, "SIP/2.0 200 OK", _sdp(FAR, 30000, "RTP/SAVP", crypto))
    rnd = lambda i: os.urandom(170)  # noqa: E731 - ciphertext + auth tag
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111).run(300, start=0.1, payload_fn=rnd)
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(300, start=0.1, payload_fn=rnd)
    res = voip(tmp_path, write_pcap(tmp_path / "srtp.pcap", sip, out, inn), sox=True)
    v = only_verdict(res)
    assert "NO-AUDIO" not in v and "ONE-WAY" not in v, v
    assert "AUDIO-UNCHECKED(encrypted)" in v, v
    assert "0 GOOD" in footer(res)


def test_rtp_without_payload_is_unreadable_not_no_audio(tmp_path):
    pcap = _call(
        tmp_path, out_kw={"payload_fn": lambda i: b""}, in_kw={"payload_fn": lambda i: b""}
    )
    v = only_verdict(voip(tmp_path, pcap, sox=True))
    assert "NO-AUDIO" not in v and "ONE-WAY" not in v, v
    assert "AUDIO-UNCHECKED(no-payload)" in v, v


def test_sox_stats_failure_is_not_good(tmp_path):
    res = voip(tmp_path, _call(tmp_path), sox=True, env={"FAKE_SOX": "fail-stats"})
    assert res.returncode == 0, res.stderr
    assert "AUDIO-UNCHECKED(stats-failed)" in only_verdict(res)


def test_sox_convert_failure_is_unchecked_and_leaves_no_audio(tmp_path):
    out = tmp_path / "wavs"
    res = voip(
        tmp_path, _call(tmp_path), "--outdir", out, sox=True, env={"FAKE_SOX": "fail-convert"}
    )
    assert res.returncode == 0, res.stderr
    assert "AUDIO-UNCHECKED(sox-failed)" in only_verdict(res)
    assert not out.exists() or list(out.iterdir()) == []


def test_good_audio_with_fake_sox_is_good(tmp_path):
    res = voip(tmp_path, _call(tmp_path), sox=True)
    assert only_verdict(res) == "GOOD", res.stdout + res.stderr
    assert "1 GOOD, 0 with problems, 0 can't tell" in footer(res)


def test_calls_sharing_a_phone_port_get_their_own_wavs(tmp_path):
    a = RtpStream(PHONE, 20000, FAR, 30000, 0x1111).run(300)
    b = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(300)
    c = RtpStream(PHONE, 20000, FAR2, 30000, 0x3333).run(300, start=10)
    d = RtpStream(FAR2, 30000, PHONE, 20000, 0x4444).run(300, start=10)
    out = tmp_path / "wavs"
    res = voip(
        tmp_path,
        write_pcap(tmp_path / "two.pcap", a, b, c, d),
        "--outdir",
        out,
        "--keep-wavs",
        sox=True,
    )
    assert len(rows(res)) == 2, res.stdout
    assert len(list(out.rglob("*.wav"))) == 4, sorted(p.name for p in out.iterdir())


def test_dir_mode_leaves_preexisting_outdir_children_alone(tmp_path):
    src = tmp_path / "caps"
    src.mkdir()
    _call(src, name="voip-lan.pcap")
    out = tmp_path / "wavs"
    (out / "keep-me").mkdir(parents=True)
    res = voip(tmp_path, "-d", src, "--outdir", out, "--no-audio")
    assert res.returncode == 0, res.stderr
    assert (out / "keep-me").is_dir()


def test_footer_never_claims_good_over_unchecked(tmp_path):
    res = voip(tmp_path, _call(tmp_path))  # no sox -> AUDIO-UNCHECKED
    assert "AUDIO-UNCHECKED(no-sox)" in only_verdict(res)
    assert "0 GOOD, 0 with problems, 1 can't tell" in footer(res)


def test_rtp_timestamp_wrap_is_not_jitter(tmp_path):
    pcap = _call(tmp_path, out_kw={"ts0": 2**32 - 160 * 100})
    v = only_verdict(voip(tmp_path, pcap, "--no-audio"))
    assert "HIGH-JITTER" not in v and "GAP" not in v, v


def test_sender_pause_is_not_jitter_or_gap(tmp_path):
    pcap = _call(tmp_path, n=400, out_kw={"gap_after": {100: 1.0}, "ts_follows_time": True})
    v = only_verdict(voip(tmp_path, pcap, "--no-audio"))
    assert "HIGH-JITTER" not in v and "GAP" not in v, v


def test_network_stall_is_a_gap_not_jitter(tmp_path):
    pcap = _call(tmp_path, n=400, in_kw={"gap_after": {100: 0.6}})
    v = only_verdict(voip(tmp_path, pcap, "--no-audio"))
    assert "GAP(600ms)" in v and "HIGH-JITTER" not in v, v


def test_sustained_jitter_is_high_jitter(tmp_path):
    gaps = {i: (0.06 if i % 2 else -0.0) for i in range(300)}
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111)
    for i in range(300):  # +-30 ms alternating arrival error
        out.packet(i * 0.02 + (0.03 if i % 2 else 0.0), 1000 + i, 160 * i, ulaw_tone(160))
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(300)
    assert gaps
    v = only_verdict(voip(tmp_path, write_pcap(tmp_path / "j.pcap", out, inn), "--no-audio"))
    assert "HIGH-JITTER(" in v, v


def test_unknown_clock_rate_is_unknown_jitter(tmp_path):
    pcap = _call(tmp_path, pt=96)
    v = only_verdict(voip(tmp_path, pcap, "--no-audio"))
    assert "UNKNOWN(jitter:clock-rate)" in v, v


def test_ipv6_call_is_analysed(tmp_path):
    pcap = _call(tmp_path, phone="fd00::10", far="2001:db8::34", in_kw={"drop": set(range(10, 25))})
    v = only_verdict(voip(tmp_path, pcap, "--no-audio"))
    assert "PACKET-LOSS(5.0%)" in v and "ONE-WAY" not in v, v


def _gw_pair(
    tmp_path, n=300, transit=0.001, offset=0.0, head=0, drop_out_wan=(), wan_dirs=("out", "in")
):
    lan_o = RtpStream(PHONE, 20000, FAR, 30000, 0x1111)
    lan_i = RtpStream(FAR, 30000, PHONE, 20000, 0x2222)
    wan_o = RtpStream(GW, 20000, FAR, 30000, 0x1111)
    wan_i = RtpStream(FAR, 30000, GW, 20000, 0x2222)
    for k in range(n + head):
        i = k - head  # i < 0: before the LAN capture started
        t, seq, ts, p = 1000.0 + i * 0.02, 1000 + k, 160 * k, ulaw_tone(160, 160 * k)
        if i >= 0:
            lan_o.packet(t, seq, ts, p)  # LAN ingress
            lan_i.packet(t + transit, seq, ts, p)  # LAN egress
        if "out" in wan_dirs and k not in drop_out_wan:
            wan_o.packet(t + transit + offset, seq, ts, p)  # WAN egress, WAN clock
        if "in" in wan_dirs:
            wan_i.packet(t + offset, seq, ts, p)  # WAN ingress, WAN clock
    lan = write_pcap(tmp_path / "10.0.0.10-lan.pcap", lan_o, lan_i)
    wan = write_pcap(tmp_path / "10.0.0.10-wan.pcap", wan_o, wan_i)
    return lan, wan


def test_gw_clock_offset_is_cancelled(tmp_path):
    v = only_verdict(voip(tmp_path, *_gw_pair(tmp_path, offset=0.1), "--no-audio"))
    assert "GW-LATENCY" not in v and "GW-LOSS" not in v and "UNKNOWN(gw" not in v, v


def test_gw_latency_is_offset_cancelled(tmp_path):
    v = only_verdict(voip(tmp_path, *_gw_pair(tmp_path, transit=0.08, offset=0.1), "--no-audio"))
    assert "GW-LATENCY(80ms)" in v, v


def test_wan_capture_starting_earlier_is_not_gw_loss(tmp_path):
    v = only_verdict(voip(tmp_path, *_gw_pair(tmp_path, head=20), "--no-audio"))
    assert "GW-LOSS" not in v, v


def test_outbound_loss_inside_the_gateway_is_gw_loss(tmp_path):
    v = only_verdict(
        voip(tmp_path, *_gw_pair(tmp_path, drop_out_wan=range(100, 120)), "--no-audio")
    )
    assert "GW-LOSS(out=20)" in v, v


def test_gw_one_direction_only_is_unknown(tmp_path):
    v = only_verdict(voip(tmp_path, *_gw_pair(tmp_path, wan_dirs=("out",)), "--no-audio"))
    assert "UNKNOWN(gw:" in v and "GW-LATENCY" not in v, v


# --------------------------------------------------------------------------- #
# DNS                                                                         #
# --------------------------------------------------------------------------- #


def dns_cli(tmp_path, pcap, *args):
    return run_cli(tmp_path, "dns-triage.py", pcap, *args)


def _dns_row(res, ip=CLIENT):
    r = [ln for ln in rows(res) if ln.split()[0] == ip]
    assert len(r) == 1, res.stdout + res.stderr
    return r[0].split()[-1]


def test_reply_from_another_resolver_does_not_answer(tmp_path):
    a = DnsBuilder(CLIENT, "10.0.0.53", cport=40000)
    b = DnsBuilder(CLIENT, "10.0.0.99", cport=40001)
    for txn in range(1, 6):
        a.query(txn, f"h{txn}.example")
        b.t = a.t
        b.response(txn, f"h{txn}.example", answers=[(300, "192.0.2.1")])
    v = _dns_row(dns_cli(tmp_path, write_pcap(tmp_path / "d.pcap", a, b)))
    assert "NO-RESPONSE(5)" in v and "UNMATCHED-REPLIES(5)" in v, v


def _raw_reply(b, msg, dt=0.01):
    b._add(udp_frame(b.rip_s, 53, CLIENT, b.cport, msg), dt)


def test_questionless_formerr_answers_the_query(tmp_path):
    b = DnsBuilder(CLIENT, "10.0.0.53")
    b.rip_s = "10.0.0.53"
    for txn in range(1, 6):
        b.query(txn, f"h{txn}.example")
        _raw_reply(b, dns_message(txn, QR | RD | RA | 1, "", question=False))
    v = _dns_row(dns_cli(tmp_path, write_pcap(tmp_path / "f.pcap", b)))
    assert "NO-RESPONSE" not in v and "FORMERR(5)" in v, v


def test_retries_are_not_unanswered(tmp_path):
    b = DnsBuilder(CLIENT, "10.0.0.53")
    for txn in range(1, 6):
        b.query(txn, f"h{txn}.example")
        b.query(txn, f"h{txn}.example", dt=1.0)
        b.response(txn, f"h{txn}.example", answers=[(300, "192.0.2.1")])
    v = _dns_row(dns_cli(tmp_path, write_pcap(tmp_path / "r.pcap", b)))
    assert "NO-RESPONSE" not in v and "RETRIES(5)" in v, v


def _tcp_dns(msgs, t0=0.0):
    fl = FlowBuilder(CLIENT, "10.0.0.53", cport=45000, sport=53)
    fl.t = t0
    fl.handshake()
    data = b"".join(struct.pack("!H", len(m)) + m for m in msgs)
    fl.c2s(1, 1, PSH | ACK, payload=data)
    return fl


def test_earlier_tcp_query_for_another_type_is_not_a_retry(tmp_path):
    tcp = _tcp_dns([dns_message(99, RD, "big.example", qtype=28)])
    b = DnsBuilder(CLIENT, "10.0.0.53")
    b.t = 1.0
    for txn in range(1, 6):
        b.query(txn, "big.example")
        b.response(txn, "big.example", tc=True)
    v = _dns_row(dns_cli(tmp_path, write_pcap(tmp_path / "t.pcap", tcp, b)))
    assert "TRUNCATED-NO-RETRY(5)" in v, v


def test_pipe_in_name_does_not_shift_columns(tmp_path):
    b = DnsBuilder(CLIENT, "10.0.0.53")
    for txn in range(1, 6):
        b.query(txn, "a|b.example")
        b.response(txn, "a|b.example", answers=[(0, "192.0.2.1")], dt=0.8)
    v = _dns_row(dns_cli(tmp_path, write_pcap(tmp_path / "p.pcap", b)))
    assert "SHORT-TTL(5)" in v and "SLOW-RESOLUTION(800ms)" in v, v


def test_pipelined_tcp_queries_are_each_counted(tmp_path):
    tcp = _tcp_dns([dns_message(i, RD, f"q{i}.example") for i in range(1, 7)])
    res = dns_cli(tmp_path, write_pcap(tmp_path / "pl.pcap", tcp), "--min-queries", "1")
    v = _dns_row(res)
    assert v == "NO-RESPONSE(6)", v
    assert "0 GOOD" in footer(res)


# --------------------------------------------------------------------------- #
# _common                                                                     #
# --------------------------------------------------------------------------- #


def test_tshark_fields_keeps_pipes_in_values(tmp_path):
    b = DnsBuilder(CLIENT, "10.0.0.53").query(1, "a|b.example")
    rows_ = _common.tshark_fields(
        write_pcap(tmp_path / "p.pcap", b), ["dns.qry.name", "dns.id"], display_filter="dns"
    )
    assert [list(r) for r in rows_] == [["a|b.example", "0x0001"]]


def test_tshark_fields_sets_aside_repeated_fields(tmp_path):
    tcp = _tcp_dns([dns_message(i, RD, f"q{i}.example") for i in range(1, 7)])
    rows_ = _common.tshark_fields(
        write_pcap(tmp_path / "pl.pcap", tcp), ["ip.src", "dns.id"], display_filter="dns"
    )
    assert list(rows_) == [] and len(rows_.incomplete) == 1
    assert len(_common.values(rows_.incomplete[0][1])) == 6


# --------------------------------------------------------------------------- #
# TCP                                                                         #
# --------------------------------------------------------------------------- #


def tcp_cli(tmp_path, pcap, *args, env=None):
    return run_cli(tmp_path, "tcp-triage.py", pcap, *args, env=env)


def _clean_flow(n=20):
    fl = FlowBuilder(cport=50000).handshake()
    seq = 1
    for _ in range(n):
        fl.c2s(seq, 1, PSH | ACK, payload=b"x" * 100)
        seq += 100
        fl.s2c(1, seq, ACK)
    return fl.c2s(seq, 1, FIN | ACK)


def test_capture_duplicates_are_not_retransmits(tmp_path):
    fl = _clean_flow()
    fl.frames = [x for t, f in fl.frames for x in ((t, f), (t + 0.00001, f))]
    v = only_verdict(tcp_cli(tmp_path, write_pcap(tmp_path / "dup.pcap", fl)))
    assert v == "CAPTURE-DUPLICATES(44)", v


def test_data_already_acked_is_spurious_not_retransmit(tmp_path):
    fl = FlowBuilder(cport=50005).handshake()
    seq = 1
    for i in range(20):
        fl.c2s(seq, 1, PSH | ACK, payload=b"x" * 100)
        seq += 100
        fl.s2c(1, seq, ACK)
        if i == 10:                      # resent after the ACK: spurious
            fl.c2s(seq - 100, 1, PSH | ACK, payload=b"x" * 100, dt=0.3)
    v = only_verdict(tcp_cli(tmp_path, write_pcap(tmp_path / "sp.pcap", fl),
                             "--retransmit-pct", "1"))
    assert "SPURIOUS-RETRANS(1)" in v and "RETRANSMITS(" not in v, v


def test_refused_connection_is_refused(tmp_path):
    fl = FlowBuilder(cport=50001, sport=443).c2s(0, 0, SYN).s2c(0, 1, RST | ACK)
    v = only_verdict(tcp_cli(tmp_path, write_pcap(tmp_path / "rst.pcap", fl)))
    assert v == "REFUSED", v


def test_missing_final_ack_is_unconfirmed(tmp_path):
    fl = FlowBuilder(cport=50002, sport=443).c2s(0, 0, SYN).s2c(0, 1, SYN | ACK)
    v = only_verdict(tcp_cli(tmp_path, write_pcap(tmp_path / "ua.pcap", fl)))
    assert v == "HALF-OPEN(unconfirmed)", v


def test_unanswered_syn_is_no_synack(tmp_path):
    fl = FlowBuilder(cport=50003, sport=443)
    for dt in (0.0, 1.0, 2.0):
        fl.c2s(0, 0, SYN, dt=dt)
    v = only_verdict(tcp_cli(tmp_path, write_pcap(tmp_path / "ns.pcap", fl)))
    assert v == "HALF-OPEN(no-synack)", v


def test_sequence_analysis_is_forced_on(tmp_path):
    prefs = tmp_path / "home" / ".config" / "wireshark"
    prefs.mkdir(parents=True)
    (prefs / "preferences").write_text("tcp.analyze_sequence_numbers: FALSE\n")
    fl = FlowBuilder(cport=50004).handshake()
    seq = 1
    for i in range(20):
        fl.c2s(seq, 1, PSH | ACK, payload=b"x" * 100)
        if i == 5:
            fl.c2s(seq, 1, PSH | ACK, payload=b"x" * 100, dt=0.3)  # RTO retransmission
        seq += 100
        fl.s2c(1, seq, ACK)
    home = str(tmp_path / "home")
    res = tcp_cli(
        tmp_path,
        write_pcap(tmp_path / "rt.pcap", fl),
        env={"HOME": home, "XDG_CONFIG_HOME": home + "/.config"},
    )
    assert "RETRANSMITS(" in only_verdict(res), res.stdout


def test_tcp_footer_counts_good_rows(tmp_path):
    res = tcp_cli(tmp_path, write_pcap(tmp_path / "c.pcap", _clean_flow()))
    assert res.returncode == 0
    assert "1 GOOD, 0 with problems, 0 can't tell" in footer(res)


def test_tcp_cli_missing_tshark_exits_nonzero(tmp_path):
    e = dict(os.environ, PATH=str(tmp_path))
    res = subprocess.run(
        [sys.executable, str(ROOT / "tcp-triage.py"), "x.pcap"],
        capture_output=True,
        text=True,
        env=e,
    )
    assert res.returncode != 0 and "tshark not on PATH" in res.stderr


load_cli("tcp-triage.py")
assert RA and TC and RST and SYN and FIN
