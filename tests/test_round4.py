"""Fixtures for the findings of the Codex re-review of 521bdb5 (round 4).

Each test rebuilds one concrete repro from that review: an RTP payload-type
mapping borrowed from unrelated SDP, audio extracted across a tunnel's outer
header, batch groups with the same stem overwriting each other's WAVs, a
secondary SSRC matched on one packet, DNS-over-TCP queries erased by a later
connection, and a GOOD tally entry under an INCOMPLETE footer.
"""

import shutil
import struct
import sys

import pytest
from pcaps import ACK, PSH, QR, RA, RD, RST, SYN, FlowBuilder, RtpStream, dns_message, write_pcap
from test_cli_verdicts import (
    FAR,
    FAR2,
    PHONE,
    _bindir,
    _call,
    _Frames,
    _sip,
    only_verdict,
    run_cli,
    voip,
)
from test_round3_dns import RESOLVER, _dns_cols
from test_round3_voip import _gw_streams, _tunnel

pytestmark = pytest.mark.skipif(not shutil.which("tshark"), reason="needs tshark")


# --------------------------------------------------------------------------- #
# 1. rtpmap is bound to the SDP media (c= address, m= port) it came from      #
# --------------------------------------------------------------------------- #


def _sdp(ip, port, pt_line="96 PCMU/8000"):
    return (
        f"v=0\no=- 1 1 IN IP4 {ip}\ns=-\nc=IN IP4 {ip}\nt=0 0\n"
        f"m=audio {port} RTP/AVP 96\na=rtpmap:{pt_line}\n"
    )


def _dyn_call(tmp_path, sdp_ports, rtp_ports, pt_line="96 PCMU/8000"):
    sip = _Frames()
    _sip(sip, 0.0, PHONE, FAR, f"INVITE sip:b@{FAR} SIP/2.0", _sdp(PHONE, sdp_ports[0], pt_line))
    _sip(sip, 0.01, FAR, PHONE, "SIP/2.0 200 OK", _sdp(FAR, sdp_ports[1], pt_line))
    a, b = rtp_ports
    out = RtpStream(PHONE, a, FAR, b, 0x1111, pt=96).run(300, start=0.1)
    inn = RtpStream(FAR, b, PHONE, a, 0x2222, pt=96).run(300, start=0.1)
    return write_pcap(tmp_path / "dyn.pcap", sip, out, inn)


def test_rtpmap_from_unrelated_sdp_media_is_not_borrowed(tmp_path):
    pcap = _dyn_call(tmp_path, (23332, 43334), (23232, 43234))
    v = only_verdict(voip(tmp_path, pcap, sox=True))
    assert "UNKNOWN(jitter:clock-rate)" in v and v != "GOOD", v


def test_unrelated_opus_rtpmap_gives_no_jitter_value(tmp_path):
    pcap = _dyn_call(tmp_path, (23332, 43334), (23232, 43234), pt_line="96 OPUS/48000")
    v = only_verdict(voip(tmp_path, pcap, "--no-audio"))
    assert "UNKNOWN(jitter:clock-rate)" in v and "HIGH-JITTER" not in v, v


def test_rtpmap_on_the_announced_media_still_applies(tmp_path):
    pcap = _dyn_call(tmp_path, (23232, 43234), (23232, 43234))
    assert only_verdict(voip(tmp_path, pcap, sox=True)) == "GOOD"


# --------------------------------------------------------------------------- #
# 2. audio extraction uses the inner endpoints and SSRC the metrics use       #
# --------------------------------------------------------------------------- #

COUNTING_SOX = """#!{py}
import sys
args = sys.argv[1:]
if "stats" in args:
    sys.stderr.write("RMS lev dB -25.00\\nRMS Tr dB -60.00\\nMax level 0.500000\\n"
                     "Flat factor 0.00\\nLength s 6.000\\n")
    sys.exit(0)
raw = open(args[6], "rb").read()
with open({log!r}, "a") as f:
    f.write(f"{{args[-1].rsplit('/', 1)[-1]}} {{raw.count(0x22)}} {{raw.count(0x11)}}\\n")
open(args[-1], "wb").write(b"RIFF")
"""


def test_audio_of_a_native_call_excludes_a_tunnel_on_its_addresses(tmp_path):
    def native(i):
        return b"\x11" * 160

    def inner(i):
        return b"\x22" * 160

    a = RtpStream(PHONE, 20000, FAR, 30000, 0x1111).run(300, payload_fn=native)
    b = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(300, payload_fn=native)
    c = _tunnel(
        RtpStream("10.0.0.11", 20000, FAR2, 30000, 0x3333).run(300, payload_fn=inner), PHONE, FAR
    )
    d = _tunnel(
        RtpStream(FAR2, 30000, "10.0.0.11", 20000, 0x4444).run(300, payload_fn=inner), FAR, PHONE
    )
    pcap = write_pcap(tmp_path / "mix.pcap", a, b, c, d)
    log = tmp_path / "sox.log"
    bindir = _bindir(tmp_path, sox=False)
    (bindir / "sox").write_text(COUNTING_SOX.format(py=sys.executable, log=str(log)))
    (bindir / "sox").chmod(0o755)
    res = run_cli(tmp_path, "voip-triage.py", pcap, "--min-packets", "50")
    assert res.returncode == 0, res.stderr
    legs = {}
    for ln in log.read_text().splitlines():
        name, tunnel_bytes, native_bytes = ln.split()
        legs[name] = (int(tunnel_bytes), int(native_bytes))
    native_legs = {n: v for n, v in legs.items() if f"_{PHONE}_" in n}
    inner_legs = {n: v for n, v in legs.items() if "_10.0.0.11_" in n}
    assert len(native_legs) == 2 and len(inner_legs) == 2, (legs, res.stdout, res.stderr)
    assert all(t == 0 and n > 0 for t, n in native_legs.values()), legs
    assert all(n == 0 for _t, n in inner_legs.values()), legs


# --------------------------------------------------------------------------- #
# 3. batch groups with the same stem keep their own WAVs                      #
# --------------------------------------------------------------------------- #


def test_same_stem_batch_groups_do_not_overwrite_wavs(tmp_path):
    d = tmp_path / "caps"
    d.mkdir()
    _call(d, name="phone.pcap")
    _call(d, name="phone.pcapng")
    out = tmp_path / "wavs"
    res = run_cli(
        tmp_path,
        "voip-triage.py",
        "-d",
        d,
        "--outdir",
        out,
        "--keep-wavs",
        "--min-packets",
        "50",
        sox=True,
    )
    assert res.returncode == 0, res.stderr
    wavs = sorted(out.rglob("*.wav"))
    assert len(wavs) == 4, [str(p.relative_to(out)) for p in wavs]
    assert len({p.parent for p in wavs}) == 2, wavs
    assert len({p.name for p in wavs}) == 4, wavs


# --------------------------------------------------------------------------- #
# 4. a secondary SSRC needs real overlap with its twin                        #
# --------------------------------------------------------------------------- #


def test_secondary_ssrc_with_one_shared_packet_is_gw_unknown(tmp_path):
    lan_o, lan_i, wan_o, wan_i = _gw_streams()
    lan_m = RtpStream(PHONE, 20000, FAR, 30000, 0x5555)
    wan_m = RtpStream("93.184.216.10", 20000, FAR, 30000, 0x5555)
    for k in range(45):
        t = 1001.0 + k * 0.02
        lan_m.packet(t + 0.005, 30000 + k, 999 + 160 * k, b"\xff" * 160)
        if k == 0:
            wan_m.packet(t + 0.006, 30000 + k, 999 + 160 * k, b"\xff" * 160)
    lan = write_pcap(tmp_path / "10.0.0.10-lan.pcap", lan_o, lan_i, lan_m)
    wan = write_pcap(tmp_path / "10.0.0.10-wan.pcap", wan_o, wan_i, wan_m)
    v = only_verdict(voip(tmp_path, lan, wan, "--no-audio"))
    assert "UNKNOWN(gw:" in v and "out-ssrc" in v, v


# --------------------------------------------------------------------------- #
# 5. DNS over TCP: a new connection does not answer an earlier one's query    #
# --------------------------------------------------------------------------- #


def _tcp_conn(fl, isn, name, txn, *, answer, close):
    fl.c2s(isn, 0, SYN)
    fl.s2c(isn + 7, isn + 1, SYN | ACK)
    fl.c2s(isn + 1, isn + 8, ACK)
    q = dns_message(txn, RD, name)
    q = struct.pack("!H", len(q)) + q
    fl.c2s(isn + 1, isn + 8, PSH | ACK, payload=q)
    if answer:
        r = dns_message(txn, QR | RD | RA, name, answers=[(300, "192.0.2.1")])
        fl.s2c(isn + 8, isn + 1 + len(q), PSH | ACK, payload=struct.pack("!H", len(r)) + r)
    if close:
        fl.c2s(isn + 1 + len(q), isn + 8, RST | ACK)


def test_dns_tcp_reply_on_a_new_connection_keeps_earlier_no_response(tmp_path):
    flows = []
    for k in range(5):
        fl = FlowBuilder("10.0.0.5", RESOLVER, cport=45000 + k, sport=53)
        fl.t = k * 0.1
        _tcp_conn(fl, 1000, f"h{k}.example", 100 + k, answer=False, close=True)
        fl.t = 5.0 + k * 0.1
        _tcp_conn(fl, 900000, f"h{k}.example", 100 + k, answer=True, close=False)
        flows.append(fl)
    res = run_cli(
        tmp_path, "dns-triage.py", write_pcap(tmp_path / "re.pcap", *flows), "--min-queries", "1"
    )
    v = _dns_cols(res)[-1]
    assert "NO-RESPONSE(5)" in v and "RETRIES" not in v, res.stdout + res.stderr


# --------------------------------------------------------------------------- #
# 6. the tag tally under an INCOMPLETE footer says what the footer says       #
# --------------------------------------------------------------------------- #


def test_incomplete_tally_does_not_say_good(capsys):
    import _common

    _common.INCOMPLETE.clear()
    _common.note_incomplete("x.pcap: 3 RTP packet(s) not analysed")
    _common.print_footer({"GOOD": 2, "PACKET-LOSS(5.0%)": 1}, "call", "=== 3 call(s) ===")
    _common.INCOMPLETE.clear()
    out = capsys.readouterr().out
    assert "GOOD" not in out, out
    assert any(
        ln.split() == ["no", "problem", "in", "data", "read", "2"] for ln in out.splitlines()
    ), out


def test_complete_tally_still_says_good(capsys):
    import _common

    _common.INCOMPLETE.clear()
    _common.print_footer({"GOOD": 2}, "call", "=== 2 call(s) ===")
    out = capsys.readouterr().out
    assert any(ln.split() == ["GOOD", "2"] for ln in out.splitlines()), out
