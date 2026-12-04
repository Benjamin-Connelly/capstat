"""Fixtures for the round 6-7 Codex check: every silence is reported.

1. A sender that stopped for 4 s with the sequence +1 and the timestamp
   advanced with the wall clock read GOOD: the pause exemption hid it. Every
   arrival gap of 500 ms or more is now reported, as GAP (the timestamp did
   not advance, or packets are missing), PAUSE (sender silence; marked
   unexpected when SDP offers no silence suppression) or GAP? (no known
   clock, so the two can't be told apart).
2. LOSS-BURST took its packet time from a stream-wide median, so a burst
   after a packet-time change read short (20 -> 30 ms hid a 210 ms burst).
   The audio missing across a burst now comes from the burst's own RTP
   timestamp step. With no known clock it falls back to arrival time and is
   labelled LOSS-BURST?. An exact 200 ms burst flags despite float rounding.
3. Plain SIP-negotiated RTP on 3478 or 5349 was marked stun-turn-port. The
   mark now needs STUN packets on the same 5-tuple.

Built from the probe shapes in the check, not copied captures.
"""

import shutil

import pytest
from conftest import load_cli
from pcaps import RtpStream, udp_frame, write_pcap
from test_cli_verdicts import FAR, PHONE, _Frames, _sdp, _sip, footer, only_verdict, rows, voip
from test_voip_triage import _c, _s

vt = load_cli("voip-triage.py")
needs_tshark = pytest.mark.skipif(not shutil.which("tshark"), reason="needs tshark")


def _pkts(n=300, ts_fn=None, t_fn=None, pt=0, drop=()):
    ts_fn = ts_fn or (lambda i: 160 * i)
    t_fn = t_fn or (lambda i: i * 0.02)
    return [(t_fn(i), 1000 + i, ts_fn(i) & 0xFFFFFFFF, pt) for i in range(n) if i not in drop]


def _pause_t(i, at=150):
    return i * 0.02 + (4.0 if i >= at else 0.0)


def _pause_ts(i, at=150):
    return 160 * i + (32000 if i >= at else 0)


# --------------------------------------------------------------------------- #
# 1. Every arrival gap >= 500 ms is reported and classified                   #
# --------------------------------------------------------------------------- #


def test_sender_starvation_is_a_pause_not_hidden():
    # Probe sender-starvation: seq +1, timestamp +32160 at 8 kHz, 4.02 s apart.
    st = vt.stream_metrics(_pkts(ts_fn=_pause_ts, t_fn=_pause_t), vt.STATIC_PT)
    assert st["gap_ms"] < 500.0, st
    assert 4019.0 < st["pause_ms"] < 4021.0, st


def test_stall_with_normal_timestamp_step_stays_a_gap():
    st = vt.stream_metrics(_pkts(t_fn=_pause_t), vt.STATIC_PT)
    assert 3999.0 < st["gap_ms"] < 4001.0 and st["pause_ms"] == 0.0, st


def test_unknown_clock_gap_is_reported_not_suppressed():
    # Probe unknown-clock-stall: PT 96 with no SDP, sequence continuous.
    st = vt.stream_metrics(_pkts(pt=96, t_fn=_pause_t), vt.STATIC_PT)
    assert st["clock"] is None and st["gap_ms"] < 500.0, st
    assert 4019.0 < st["gap_unknown_ms"] < 4021.0, st


def test_short_silences_are_not_pauses():
    st = vt.stream_metrics(
        _pkts(
            ts_fn=lambda i: _pause_ts(i) // 10, t_fn=lambda i: i * 0.02 + (0.4 if i >= 150 else 0.0)
        ),
        vt.STATIC_PT,
    )
    assert st["pause_ms"] == 0.0 and st["gap_unknown_ms"] == 0.0, st


@pytest.mark.parametrize(
    "kw,expect",
    [
        ({"pause_ms": 4020.0}, ["PAUSE(4020ms)"]),
        ({"pause_ms": 4020.0, "silence_supp": True}, ["PAUSE(4020ms)"]),
        ({"pause_ms": 4020.0, "silence_supp": False}, ["PAUSE(4020ms,unexpected)"]),
        ({"pause_ms": 499.0}, []),
        ({"gap_unknown_ms": 4020.0}, ["GAP?(4020ms)"]),
        ({"gap_ms": 500.0}, ["GAP(500ms)"]),
    ],
)
def test_diagnose_reports_every_silence(kw, expect):
    assert vt.diagnose(_c(**{"in": _s(**kw)})) == expect


def test_unexpected_pause_wins_over_a_longer_expected_one():
    c = _c(
        out=_s(pause_ms=9000.0, silence_supp=True),
        **{"in": _s(pause_ms=4020.0, silence_supp=False)},
    )
    assert vt.diagnose(c) == ["PAUSE(4020ms,unexpected)"]


@pytest.mark.parametrize(
    "text,expect",
    [
        (
            "v=0\nc=IN IP4 10.0.0.1\nm=audio 20000 RTP/AVP 0\na=rtpmap:0 PCMU/8000\n"
            "a=silenceSupp:off - - - -\n",
            False,
        ),
        ("v=0\nc=IN IP4 10.0.0.1\nm=audio 20000 RTP/AVP 0\na=rtpmap:0 PCMU/8000\n", False),
        ("v=0\nc=IN IP4 10.0.0.1\nm=audio 20000 RTP/AVP 0 13\n", True),
        ("v=0\nc=IN IP4 10.0.0.1\nm=audio 20000 RTP/AVP 0 96\na=rtpmap:96 CN/8000\n", True),
        ("v=0\nc=IN IP4 10.0.0.1\na=silenceSupp:on - - - -\nm=audio 20000 RTP/AVP 0\n", True),
    ],
)
def test_sdp_silence_suppression(text, expect):
    assert vt.sdp_silence_supp(text) == {("10.0.0.1", 20000): expect}


def _pause_call(tmp_path, extra=None):
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111)
    for i in range(400):
        out.packet(_pause_t(i, 200), 1000 + i, _pause_ts(i, 200), bytes(160))
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(400)
    flows = [out, inn]
    if extra is not None:
        sip = _Frames()
        _sip(
            sip,
            0.0,
            PHONE,
            FAR,
            f"INVITE sip:b@{FAR} SIP/2.0",
            _sdp(PHONE, 20000, "RTP/AVP", extra),
        )
        _sip(sip, 0.01, FAR, PHONE, "SIP/2.0 200 OK", _sdp(FAR, 30000, "RTP/AVP", extra))
        flows.insert(0, sip)
    return voip(tmp_path, write_pcap(tmp_path / "pause.pcap", *flows), "--no-audio")


@needs_tshark
@pytest.mark.parametrize(
    "extra,tag",
    [
        ("a=silenceSupp:off - - - -\n", "PAUSE(4020ms,unexpected)"),
        ("a=rtpmap:13 CN/8000\n", "PAUSE(4020ms)"),
        (None, "PAUSE(4020ms)"),
    ],
)
def test_pause_call_is_a_finding_not_good(tmp_path, extra, tag):
    res = _pause_call(tmp_path, extra)
    assert only_verdict(res).split(",AUDIO")[0] == tag, res.stdout + res.stderr
    assert " 0 GOOD, 1 with findings" in footer(res), footer(res)


# --------------------------------------------------------------------------- #
# 2. LOSS-BURST from the burst's own timestamp step                           #
# --------------------------------------------------------------------------- #


def _switch(early, late, lost, n=600, cut=300, pt=0):
    """A stream whose packet time changes from `early` to `late` ms at `cut`,
    with `lost` packets missing from `cut` on (the probe-rtp.py shape)."""
    out, elapsed, ticks = [], 0, 0
    for i in range(n):
        width = early if i < cut else late
        if not cut <= i < cut + lost:
            out.append((elapsed / 1000, 1000 + i, ticks, pt))
        elapsed += width
        ticks += width * 8
    return out


@pytest.mark.parametrize(
    "early,late,lost,ms",
    [
        (20, 30, 7, 210.0),
        (30, 20, 7, 140.0),
        (10, 20, 10, 200.0),
        (20, 60, 4, 240.0),
        (60, 20, 4, 80.0),
        (20, 20, 9, 180.0),
    ],
)
def test_burst_after_packet_time_change(early, late, lost, ms):
    st = vt.stream_metrics(_switch(early, late, lost), vt.STATIC_PT)
    assert st["burst_ms"] == ms and not st["burst_unknown"], st
    flagged = vt.diagnose(_c(**{"in": _s(burst_ms=st["burst_ms"])}))
    assert flagged == ([f"LOSS-BURST({ms:.0f}ms)"] if ms >= 200 else []), flagged


@pytest.mark.parametrize("ptime,lost", [(10, 20), (20, 10), (30, 7), (60, 4)])
def test_unknown_clock_exact_200ms_burst_flags(ptime, lost):
    pk = [(t, s, ts, 96) for t, s, ts, _ in _switch(ptime, ptime, lost)]
    st = vt.stream_metrics(pk, vt.STATIC_PT)
    assert st["burst_unknown"] and abs(st["burst_ms"] - lost * ptime) < 0.01, st
    v = vt.diagnose(_c(**{"in": _s(burst_ms=st["burst_ms"], burst_unknown=True)}))
    assert v == [f"LOSS-BURST?({lost * ptime}ms)"], v


@pytest.mark.parametrize("ms,expect", [(199.99999999999997, ["LOSS-BURST(200ms)"]), (199.9, [])])
def test_burst_threshold_float_epsilon(ms, expect):
    assert vt.diagnose(_c(**{"in": _s(burst_ms=ms)})) == expect


# --------------------------------------------------------------------------- #
# 3. stun-turn-port needs STUN on the 5-tuple                                 #
# --------------------------------------------------------------------------- #

STUN_BINDING = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + bytes(range(12))


def _port_call(tmp_path, port, *, stun):
    out = RtpStream(PHONE, 52364, FAR, port, 0x1111).run(300, start=0.1)
    inn = RtpStream(FAR, port, PHONE, 52364, 0x2222).run(300, start=0.1)
    sig = _Frames()
    _sip(sig, 0.0, PHONE, FAR, f"INVITE sip:b@{FAR} SIP/2.0", _sdp(PHONE, 52364, "RTP/AVP"))
    _sip(sig, 0.01, FAR, PHONE, "SIP/2.0 200 OK", _sdp(FAR, port, "RTP/AVP"))
    if stun:
        sig.frames.append((0.05, udp_frame(PHONE, 52364, FAR, port, STUN_BINDING)))
    return voip(tmp_path, write_pcap(tmp_path / "p.pcap", sig, out, inn), "--no-audio")


@needs_tshark
@pytest.mark.parametrize("port", [3478, 5349])
def test_sip_rtp_on_stun_port_without_stun_is_analysed(tmp_path, port):
    res = _port_call(tmp_path, port, stun=False)
    assert rows(res) and "stun-turn-port" not in res.stdout, res.stdout + res.stderr


@needs_tshark
@pytest.mark.parametrize("port", [3478, 5349])
def test_media_with_stun_on_stun_port_is_marked(tmp_path, port):
    res = _port_call(tmp_path, port, stun=True)
    assert only_verdict(res) == "AUDIO-UNCHECKED(disabled),UNKNOWN(stun-turn-port)", (
        res.stdout + res.stderr
    )
