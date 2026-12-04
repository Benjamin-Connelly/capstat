"""VoIP and footer CLI fixtures for the findings of the Codex re-review of 6d2e9b1.

Each test rebuilds one concrete repro from the re-review. Principle under
test, now applied to stdout: anything that makes the analysis incomplete shows
on the row (UNKNOWN / AUDIO-UNCHECKED) or as an INCOMPLETE footer line, and the
footer never says GOOD over a run that lost data.
"""

import shutil
import sys

import pytest
from pcaps import (
    RtpStream,
    _ip_bytes,
    _ipv4,
    ulaw_tone,
    write_pcap,
)
from test_cli_verdicts import (
    FAR,
    FAR2,
    GW,
    PHONE,
    _call,
    _Frames,
    _sip,
    only_verdict,
    voip,
)

pytestmark = pytest.mark.skipif(not shutil.which("tshark"), reason="needs tshark")


def _tunnel(stream, outer_src="198.51.100.1", outer_dst="198.51.100.2"):
    """Re-wrap every IPv4 frame of `stream` in an outer IPv4 header (IP-in-IP)."""
    o_s, o_d = _ip_bytes(outer_src), _ip_bytes(outer_dst)
    stream.frames = [(t, f[:14] + _ipv4(o_s, o_d, f[14:], proto=4)) for t, f in stream.frames]
    return stream


# --------------------------------------------------------------------------- #
# VoIP                                                                        #
# --------------------------------------------------------------------------- #


def test_reused_outdir_keeps_earlier_wavs(tmp_path):
    out = tmp_path / "wavs"
    out.mkdir()
    prior = {}
    for side in ("OUT", "IN"):
        p = out / f"call001_{PHONE}_20000_{side}.wav"
        p.write_bytes(b"prior run")
        prior[p] = b"prior run"
    res = voip(tmp_path, _call(tmp_path), "--outdir", out, sox=True)
    assert only_verdict(res) == "GOOD", res.stdout + res.stderr
    for p, data in prior.items():
        assert p.is_file() and p.read_bytes() == data, p


def test_each_run_writes_its_own_subdirectory(tmp_path):
    out = tmp_path / "wavs"
    pcap = _call(tmp_path)
    for _ in range(2):
        res = voip(tmp_path, pcap, "--outdir", out, "--keep-wavs", sox=True)
        assert res.returncode == 0, res.stderr
    runs = [d for d in out.iterdir() if d.is_dir()]
    assert len(runs) == 2, sorted(p.name for p in out.iterdir())
    assert len(list(out.rglob("*.wav"))) == 4


def _gw_streams(ssrc_in=0x2222, n=300, in_seq0=5000):
    lan_o = RtpStream(PHONE, 20000, FAR, 30000, 0x1111)
    lan_i = RtpStream(FAR, 30000, PHONE, 20000, ssrc_in)
    wan_o = RtpStream(GW, 20000, FAR, 30000, 0x1111)
    wan_i = RtpStream(FAR, 30000, GW, 20000, ssrc_in)
    for k in range(n):
        t, p = 1000.0 + k * 0.02, ulaw_tone(160, 160 * k)
        lan_o.packet(t, 1000 + k, 160 * k, p)
        wan_o.packet(t + 0.001, 1000 + k, 160 * k, p)
        wan_i.packet(t, in_seq0 + k, 7 + 160 * k, p)
        lan_i.packet(t + 0.001, in_seq0 + k, 7 + 160 * k, p)
    return lan_o, lan_i, wan_o, wan_i


def test_gw_loss_on_a_minor_ssrc_is_gw_loss(tmp_path):
    lan_o, lan_i, wan_o, wan_i = _gw_streams()
    lan_m = RtpStream(PHONE, 20000, FAR, 30000, 0x5555)
    wan_m = RtpStream(GW, 20000, FAR, 30000, 0x5555)
    for k in range(100):
        t, p = 1001.0 + k * 0.02, ulaw_tone(160, 160 * k)
        lan_m.packet(t + 0.005, 30000 + k, 999 + 160 * k, p)
        if not 30 <= k < 50:
            wan_m.packet(t + 0.006, 30000 + k, 999 + 160 * k, p)
    lan = write_pcap(tmp_path / "10.0.0.10-lan.pcap", lan_o, lan_i, lan_m)
    wan = write_pcap(tmp_path / "10.0.0.10-wan.pcap", wan_o, wan_i, wan_m)
    v = only_verdict(voip(tmp_path, lan, wan, "--no-audio"))
    assert "GW-LOSS(out=20)" in v, v


def test_same_ssrc_both_directions_matches_its_own_direction(tmp_path):
    lan_o, lan_i, wan_o, wan_i = _gw_streams(ssrc_in=0x1111)
    lan = write_pcap(tmp_path / "10.0.0.10-lan.pcap", lan_o, lan_i)
    wan = write_pcap(tmp_path / "10.0.0.10-wan.pcap", wan_o, wan_i)
    v = only_verdict(voip(tmp_path, lan, wan, "--no-audio"))
    assert "UNKNOWN(gw" not in v and "GW-LOSS" not in v, v


def test_dynamic_pt_takes_its_codec_from_sdp_media_attr(tmp_path):
    def sdp(ip, port):
        return (
            f"v=0\no=- 1 1 IN IP4 {ip}\ns=-\nc=IN IP4 {ip}\nt=0 0\n"
            f"m=audio {port} RTP/AVP 96\na=rtpmap:96 PCMU/8000\n"
        )

    sip = _Frames()
    _sip(sip, 0.0, PHONE, FAR, f"INVITE sip:b@{FAR} SIP/2.0", sdp(PHONE, 20000))
    _sip(sip, 0.01, FAR, PHONE, "SIP/2.0 200 OK", sdp(FAR, 30000))
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111, pt=96).run(300, start=0.1)
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222, pt=96).run(300, start=0.1)
    res = voip(tmp_path, write_pcap(tmp_path / "dyn.pcap", sip, out, inn), sox=True)
    assert only_verdict(res) == "GOOD", res.stdout + res.stderr


def test_codec_change_in_a_leg_is_not_decoded_as_g711(tmp_path):
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111)
    for i in range(300):
        out.pt = 0 if i < 150 else 18
        out.packet(
            i * 0.02, 1000 + i, 160 * i, ulaw_tone(160, 160 * i) if i < 150 else b"\x00" * 20
        )
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(300)
    v = only_verdict(voip(tmp_path, write_pcap(tmp_path / "cc.pcap", out, inn), sox=True))
    assert v != "GOOD" and "AUDIO-UNCHECKED(codec-change)" in v, v


def test_tunnelled_rtp_is_not_silently_dropped(tmp_path):
    a = RtpStream(PHONE, 20000, FAR, 30000, 0x1111).run(300)
    b = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(300)
    c = _tunnel(RtpStream("10.0.0.11", 20000, FAR2, 30000, 0x3333).run(300, drop=range(50, 80)))
    d = _tunnel(RtpStream(FAR2, 30000, "10.0.0.11", 20000, 0x4444).run(300))
    res = voip(tmp_path, write_pcap(tmp_path / "ipip.pcap", a, b, c, d), "--no-audio")
    assert "PACKET-LOSS(10.0%)" in res.stdout, res.stdout + res.stderr


def test_failed_extraction_pass_keeps_the_packet_verdict(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    real = shutil.which("tshark")
    (bindir / "tshark").write_text(
        f"#!{sys.executable}\nimport os, sys\n"
        "if any('rtp.payload' in a for a in sys.argv):\n"
        "    sys.stderr.write('boom\\n'); sys.exit(2)\n"
        f"os.execv({real!r}, [{real!r}] + sys.argv[1:])\n"
    )
    (bindir / "tshark").chmod(0o755)
    res = voip(tmp_path, _call(tmp_path, in_kw={"drop": set(range(10, 25))}), sox=True)
    assert res.returncode == 0, res.stderr
    v = only_verdict(res)
    assert "PACKET-LOSS(5.0%)" in v and "AUDIO-UNCHECKED(extract-failed)" in v, v


def test_same_ssrc_source_restart_is_not_jitter(tmp_path):
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111)
    for i in range(300):
        seq, ts = (1000 + i, 160 * i) if i < 150 else (40000 + i, 987654321 + 160 * i)
        out.packet(i * 0.02, seq, ts, ulaw_tone(160, 160 * i))
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(300)
    v = only_verdict(voip(tmp_path, write_pcap(tmp_path / "rs.pcap", out, inn), "--no-audio"))
    assert "HIGH-JITTER" not in v and "GAP" not in v, v


def test_no_good_calls_means_no_good_deleted_message(tmp_path):
    pcap = _call(
        tmp_path, out_kw={"payload_fn": lambda i: b""}, in_kw={"payload_fn": lambda i: b""}
    )
    res = voip(tmp_path, pcap, sox=True)
    assert "AUDIO-UNCHECKED(no-payload)" in only_verdict(res)
    assert "GOOD calls' audio is deleted" not in res.stderr, res.stderr


def test_footer_with_incomplete_never_says_good(capsys):
    import _common

    _common.INCOMPLETE.clear()
    _common.note_incomplete("x.pcap: 3 RTP packet(s) not analysed")
    _common.print_footer({"GOOD": 1}, "call", "=== 1 call(s) ===")
    _common.INCOMPLETE.clear()
    out = capsys.readouterr().out
    assert "INCOMPLETE" in out and "3 RTP packet(s)" in out, out
    assert not any("GOOD" in ln for ln in out.splitlines() if ln.startswith("=== ")), out
