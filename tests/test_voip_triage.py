"""Guards the voip-triage.py ↔ _common wiring: the module must still load and
use the shared is_private after the helper was extracted to _common."""
from conftest import load_cli

import _common

voip = load_cli("voip-triage.py")


def test_voip_module_loads():
    assert hasattr(voip, "diagnose")
    assert hasattr(voip, "parse_streams")


def test_voip_uses_shared_is_private():
    assert voip.is_private is _common.is_private
    assert voip.is_private("10.0.0.1")
    assert not voip.is_private("8.8.8.8")


# --------------------------------------------------------------------------- #
# Behaviour: every README verdict, plus the silent-failure regressions.        #
# --------------------------------------------------------------------------- #
import os  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402
from conftest import ROOT  # noqa: E402
from pcaps import (  # noqa: E402
    PT_G729,
    PT_PCMA,
    ULAW_SILENCE,
    RtpStream,
    ulaw_tone,
    write_pcap,
)

PHONE, FAR = "10.0.0.10", "93.184.216.34"   # private phone, public far end


def _call(tmp_path, name="call.pcap", n=300, out_kw=None, in_kw=None,
          phone=PHONE, far=FAR, pt=0):
    out = RtpStream(phone, 20000, far, 30000, 0x1111, pt=pt).run(n, **(out_kw or {}))
    inn = RtpStream(far, 30000, phone, 20000, 0x2222, pt=pt).run(n, **(in_kw or {}))
    return write_pcap(tmp_path / name, out, inn)


def _run(tmp_path, *args, sox=False):
    """Run the CLI with a PATH holding tshark (and sox only if asked)."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    tools = ["tshark", "mergecap"] + (["sox"] if sox else [])
    for tool in tools:
        if (src := shutil.which(tool)) and not (bindir / tool).exists():
            (bindir / tool).symlink_to(src)
    env = dict(os.environ, PATH=str(bindir))
    return subprocess.run([sys.executable, str(ROOT / "voip-triage.py"), *map(str, args)],
                          capture_output=True, text=True, env=env, cwd=tmp_path)


def _verdict(res):
    rows = [ln for ln in res.stdout.splitlines() if ln[:1] == " " and ":" in ln[:30]]
    assert len(rows) == 1, res.stdout + res.stderr
    return rows[0].split()[-1]


def test_runs_without_sox_and_says_audio_unchecked(tmp_path):
    res = _run(tmp_path, _call(tmp_path), "--min-packets", "50")
    assert res.returncode == 0, res.stderr
    assert "sox not on PATH" in res.stderr
    assert "AUDIO-UNCHECKED(no-sox)" in _verdict(res)


def test_duplicates_do_not_drop_a_direction(tmp_path):
    pcap = _call(tmp_path, in_kw={"dup": {5, 6, 7}})
    rows = voip.parse_streams(pcap)
    assert [r["lost"] for r in rows] == [0, 0]
    assert sorted(r["dups"] for r in rows) == [0, 3]
    v = _verdict(_run(tmp_path, pcap, "--min-packets", "50", "--no-audio"))
    assert "ONE-WAY" not in v and "PACKET-LOSS" not in v


def test_private_to_private_call_is_analysed(tmp_path):
    pcap = _call(tmp_path, far="10.0.0.20", out_kw={"drop": set(range(10, 20))})
    v = _verdict(_run(tmp_path, pcap, "--min-packets", "50", "--no-audio"))
    assert "PACKET-LOSS(3.3%)" in v


def test_one_way_when_a_direction_sends_nothing(tmp_path):
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111).run(300)
    pcap = write_pcap(tmp_path / "ow.pcap", out)
    assert _verdict(_run(tmp_path, pcap, "--min-packets", "50", "--no-audio")) \
        .startswith("ONE-WAY")


def test_packet_loss_jitter_short_call_end_to_end(tmp_path):
    pcap = _call(tmp_path, n=400, in_kw={"drop": set(range(50, 70)),
                                          "gap_after": {100: 0.6}})
    v = _verdict(_run(tmp_path, pcap, "--min-packets", "50", "--no-audio"))
    assert "PACKET-LOSS(5.0%)" in v and "GAP(600ms)" in v and "SHORT-CALL" not in v
    assert "HIGH-JITTER" not in v          # one stall is a gap, not jitter
    short = _call(tmp_path, name="short.pcap", n=100)
    assert "SHORT-CALL" in _verdict(_run(tmp_path, short, "--min-packets", "50",
                                         "--no-audio"))


def test_skipped_calls_are_reported(tmp_path):
    res = _run(tmp_path, _call(tmp_path), "--no-audio")   # 300 pkts < default 1000
    assert "1 call(s) below --min-packets=1000 NOT analysed" in res.stdout


def test_default_outdir_is_private_and_unpredictable(tmp_path):
    d = voip.prepare_outdir(None, "lan")
    try:
        assert d != Path("/tmp/voip_triage_lan")
        assert (d.stat().st_mode & 0o777) == 0o700
    finally:
        d.rmdir()


def test_codec_mapping():
    assert voip.audio_codec("g711U") == "ul"
    assert voip.audio_codec("ITU-T G.711 PCMU") == "ul"
    assert voip.audio_codec("g711A") == "al"
    assert voip.audio_codec("g729") is None
    assert voip.audio_codec("g722") is None


def test_encrypted_payload_detected():
    assert voip.looks_encrypted(os.urandom(32000))
    assert not voip.looks_encrypted(ulaw_tone(32000))
    assert not voip.looks_encrypted(ULAW_SILENCE * 200)
    assert not voip.looks_encrypted(os.urandom(1000))   # too little to judge


# --- diagnose(): one case per README verdict -------------------------------- #

def _s(**kw):
    base = {"pkts": 1000, "lost": 0, "max_delta": 20.0, "mean_jitter": 1.0,
            "end": 60.0, "ssrc": "0x1", "pt": "g711U", "max_jitter": 1.0}
    base.update(kw)
    return base


def _c(**kw):
    c = {"out": _s(), "in": _s(), "out_class": "SPEECH", "in_class": "SPEECH",
         "no_out_audio": False, "no_in_audio": False, "duration": 60.0,
         "out_stats": {"rms_db": -25.0}, "in_stats": {"rms_db": -25.0},
         "out_total_pkts": 1000, "in_total_pkts": 1000}
    c.update(kw)
    return c


@pytest.mark.parametrize("kw,expect", [
    ({}, []),
    ({"in_class": "SILENT"}, ["ONE-WAY"]),
    ({"no_in_audio": True}, ["ONE-WAY"]),
    ({"no_in_audio": True, "no_out_audio": True}, ["NO-AUDIO"]),
    ({"in_class": "SILENT", "out_class": "SILENT"}, ["DEAD-CALL"]),
    ({"in_class": "TONE", "out_class": "SILENT"}, ["EARLY-MEDIA-STUCK"]),
    ({"in": _s(lost=20)}, ["PACKET-LOSS(2.0%)"]),
    ({"in": _s(mean_jitter=25.0, max_jitter=40.0)}, ["HIGH-JITTER(mean=25ms,max=40ms)"]),
    ({"in": _s(max_delta=600.0)}, []),              # a sender pause is not a gap
    ({"in": _s(gap_ms=600.0)}, ["GAP(600ms)"]),
    ({"in": _s(mean_jitter=None, max_jitter=None)}, ["UNKNOWN(jitter:clock-rate)"]),
    ({"in": _s(mean_jitter=12.0, lost=8)}, ["ROBOTIC-RISK"]),
    ({"in_stats": {"rms_db": -42.0}}, ["LOW-VOLUME(in)"]),
    ({"duration": 3.0}, ["SHORT-CALL"]),
    ({"in": _s(end=50.0)}, ["PREMATURE-END(10s)"]),
    ({"in_total_pkts": 500}, ["IMBALANCE(50%)"]),
    ({"gw_tags": ["GW-LATENCY(80ms)"]}, ["GW-LATENCY(80ms)"]),
    ({"gw_tags": ["UNKNOWN(gw:no-in-match)", "GW-LOSS(out=9)"]},
     ["GW-LOSS(out=9)", "UNKNOWN(gw:no-in-match)"]),
    ({"in": _s(lost=-5)}, []),                                   # duplicates
    ({"in_class": "UNCHECKED", "audio_notes": ["g729"]}, ["AUDIO-UNCHECKED(g729)"]),
])
def test_diagnose_each_verdict(kw, expect):
    assert voip.diagnose(_c(**kw)) == expect


def test_ssrc_change_mid_call_is_not_premature_end():
    rows = [
        {**_s(ssrc="0xa", pkts=1500, end=30.0, start=0.0), "sip": PHONE, "sport": 2,
         "dip": FAR, "dport": 3},
        {**_s(ssrc="0xb", pkts=1400, end=60.0, start=30.0), "sip": PHONE, "sport": 2,
         "dip": FAR, "dport": 3},
        {**_s(ssrc="0xc", pkts=2900, end=60.0, start=0.0), "sip": FAR, "sport": 3,
         "dip": PHONE, "dport": 2},
    ]
    (c,) = voip.pair_calls(rows).values()
    c.update(_c(out=c["out"], **{"in": c["in"]}), out_total_pkts=2900,
             in_total_pkts=2900, out_end=c["out_end"], in_end=c["in_end"])
    assert voip.diagnose(c) == []


@pytest.mark.parametrize("stats,cls", [
    (None, "NO-DATA"),
    ({"length_s": 10, "rms_db": -60, "max_level": 0.01, "flat_factor": 0}, "SILENT"),
    ({"length_s": 10, "rms_db": -20, "max_level": 0.5, "flat_factor": 8}, "TONE"),
    ({"length_s": 10, "rms_db": -25, "max_level": 0.5, "flat_factor": 0}, "SPEECH"),
    ({"length_s": 10, "rms_db": -5, "max_level": 1.0, "flat_factor": 0}, "MIXED"),
])
def test_classify_audio(stats, cls):
    assert voip.classify_audio(stats) == cls


@pytest.mark.skipif(not shutil.which("sox"), reason="sox not installed")
def test_alaw_call_is_speech_with_sox(tmp_path):   # pragma: no cover - needs sox
    pcap = _call(tmp_path, pt=PT_PCMA)
    assert "ONE-WAY" not in _verdict(_run(tmp_path, pcap, "--min-packets", "50", sox=True))


def test_g729_call_is_audio_unchecked_not_one_way(tmp_path):
    pcap = _call(tmp_path, pt=PT_G729, in_kw={"payload_fn": lambda i: b"\x00" * 20})
    v = _verdict(_run(tmp_path, pcap, "--min-packets", "50"))
    assert "ONE-WAY" not in v and "AUDIO-UNCHECKED" in v


def test_b2bua_reusing_ssrc_on_both_legs_is_not_one_way(tmp_path):
    # An SBC/B2BUA relays media and keeps the SSRC: the same SSRC appears on two
    # 4-tuples inside ONE capture (Wireshark sample SIP_CALL_RTP_G711 does this).
    sbc, a, b = "10.0.0.1", "10.0.0.50", "10.0.0.60"
    legs = [RtpStream(a, 4000, sbc, 40000, 0xAAAA).run(300),
            RtpStream(sbc, 40002, b, 8000, 0xAAAA).run(300),
            RtpStream(b, 8000, sbc, 40002, 0xBBBB).run(300),
            RtpStream(sbc, 40000, a, 4000, 0xBBBB).run(300)]
    res = _run(tmp_path, write_pcap(tmp_path / "b2bua.pcap", *legs),
               "--min-packets", "50", "--no-audio")
    rows = [ln for ln in res.stdout.splitlines() if "10.0.0.1:" in ln]
    assert len(rows) == 2 and not any("ONE-WAY" in r for r in rows), res.stdout


def test_no_audio_run_does_not_claim_all_good(tmp_path):
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111).run(300)
    res = _run(tmp_path, write_pcap(tmp_path / "ow.pcap", out), "--min-packets", "50")
    assert "GOOD" not in res.stderr


def test_sequence_wraparound_is_not_loss(tmp_path):
    pcap = _call(tmp_path, out_kw={"seq0": 65400}, in_kw={"seq0": 65500})
    v = _verdict(_run(tmp_path, pcap, "--min-packets", "50", "--no-audio"))
    assert "PACKET-LOSS" not in v


def test_reordering_is_not_counted_as_loss(tmp_path):
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111)
    for i in range(300):                       # swap every 10th pair in time
        j = i + 1 if i % 10 == 0 else (i - 1 if i % 10 == 1 else i)
        out.packet(i * 0.02, 1000 + j, 160 * j, ulaw_tone(160, 160 * j))
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(300)
    v = _verdict(_run(tmp_path, write_pcap(tmp_path / "ro.pcap", out, inn),
                      "--min-packets", "50", "--no-audio"))
    assert "PACKET-LOSS" not in v, v
