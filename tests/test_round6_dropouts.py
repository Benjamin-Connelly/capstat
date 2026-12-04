"""Fixtures for the two dropout blind spots the round 5 Codex check found.

1. A 4 s media interruption that coincided with a backwards RTP timestamp
   reset read GOOD: the reset suppressed the gap. GAP now comes from arrival
   times; a reset only resets jitter tracking.
2. A 4 s burst of lost packets in a 7-minute call is under 1 % loss and read
   GOOD. The longest run of missing sequence numbers, in ms of audio, is now
   reported per row and flagged as LOSS-BURST at 200 ms or more.

Built from the probe shapes in the round 5 check, not copied captures.
"""

import shutil

import pytest
from conftest import load_cli
from pcaps import RtpStream, ulaw_tone, write_pcap
from test_cli_verdicts import FAR, PHONE, only_verdict, rows, voip

vt = load_cli("voip-triage.py")
needs_tshark = pytest.mark.skipif(not shutil.which("tshark"), reason="needs tshark")

TONE = ulaw_tone(160)


def _pkts(n=300, ts_fn=None, t_fn=None, seq_fn=None, pt=0, drop=()):
    """[(time, seq, rtp_timestamp, pt)] of a 20 ms stream, shaped by the fns."""
    ts_fn = ts_fn or (lambda i: 160 * i)
    t_fn = t_fn or (lambda i: i * 0.02)
    seq_fn = seq_fn or (lambda i: 1000 + i)
    return [(t_fn(i), seq_fn(i) & 0xFFFF, ts_fn(i) & 0xFFFFFFFF, pt)
            for i in range(n) if i not in drop]


def _after(i, at=150, s=4.0):
    return i * 0.02 + (s if i >= at else 0.0)


# --------------------------------------------------------------------------- #
# 1. GAP from arrival times; a timestamp restart never hides it               #
# --------------------------------------------------------------------------- #


def test_backwards_reset_with_interruption_is_a_gap():
    # Probe reset-and-gap: seq +1, timestamp 347200 -> 0, 4.02 s between arrivals.
    st = vt.stream_metrics(
        _pkts(ts_fn=lambda i: 347200 + 160 * i if i < 150 else 160 * (i - 150), t_fn=_after),
        vt.STATIC_PT)
    assert st["ts_resets"] == 1
    assert 4019.0 < st["gap_ms"] < 4021.0, st["gap_ms"]
    assert st["mean_jitter"] < 0.5, st      # the reset still resets jitter


def test_forward_leap_with_interruption_is_a_gap():
    st = vt.stream_metrics(
        _pkts(ts_fn=lambda i: 160 * i + (8000 * 60 if i >= 150 else 0), t_fn=_after),
        vt.STATIC_PT)
    assert st["ts_resets"] == 1
    assert 4019.0 < st["gap_ms"] < 4021.0, st["gap_ms"]


def test_sequence_restart_with_interruption_is_a_gap():
    st = vt.stream_metrics(
        _pkts(seq_fn=lambda i: 1000 + i if i < 150 else 30000 + i, t_fn=_after),
        vt.STATIC_PT)
    assert 4019.0 < st["gap_ms"] < 4021.0, st["gap_ms"]


def test_reset_without_interruption_is_one_packet_interval():
    # The fax call: its largest arrival gap (286 ms) is the only gap it has.
    st = vt.stream_metrics(
        _pkts(ts_fn=lambda i: 347200 + 160 * i if i < 150 else 160 * (i - 150),
              t_fn=lambda i: i * 0.02 + (0.266 if i >= 150 else 0.0)),
        vt.STATIC_PT)
    assert 285.0 < st["gap_ms"] < 287.0, st["gap_ms"]


def test_lost_packets_gap_counts_the_silence():
    st = vt.stream_metrics(_pkts(drop=set(range(100, 300 - 50))), vt.STATIC_PT)
    assert 3019.0 < st["gap_ms"] < 3021.0, st["gap_ms"]


@needs_tshark
def test_reset_and_gap_call_is_a_gap(tmp_path):
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111)
    for i in range(400):
        out.packet(_after(i, 200), 1000 + i,
                   347200 + 160 * i if i < 200 else 160 * (i - 200), TONE)
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(400, payload_fn=lambda i: TONE)
    v = only_verdict(voip(tmp_path, write_pcap(tmp_path / "rg.pcap", out, inn), "--no-audio"))
    assert "GAP(4020ms)" in v, v


# --------------------------------------------------------------------------- #
# 2. LOSS-BURST from sequence numbers                                         #
# --------------------------------------------------------------------------- #


def test_longest_burst_in_ms_from_timestamp_step():
    st = vt.stream_metrics(_pkts(n=1000, drop=set(range(100, 109)) | set(range(500, 503))),
                           vt.STATIC_PT)
    assert st["burst_pkts"] == 9 and st["ptime_ms"] == 20.0
    assert st["burst_ms"] == 180.0, st


def test_burst_uses_median_arrival_without_a_clock():
    # PT 96 with no SDP: no clock rate, so packet time comes from arrival (30 ms).
    st = vt.stream_metrics(_pkts(n=500, ts_fn=lambda i: 240 * i, t_fn=lambda i: i * 0.03,
                                 pt=96, drop=set(range(200, 210))), vt.STATIC_PT)
    assert st["clock"] is None and st["burst_pkts"] == 10
    assert abs(st["burst_ms"] - 300.0) < 0.01, st


def test_burst_ignores_reordering_and_duplicates():
    pk = _pkts(n=300)
    pk[100], pk[101] = pk[101], pk[100]
    pk.insert(50, pk[50])
    st = vt.stream_metrics(pk, vt.STATIC_PT)
    assert st["burst_pkts"] == 0 and st["burst_ms"] == 0.0, st


@pytest.mark.parametrize("ms,expect", [(199.9, []), (200.0, ["LOSS-BURST(200ms)"]),
                                       (4000.0, ["LOSS-BURST(4000ms)"])])
def test_diagnose_flags_burst_at_200ms(ms, expect):
    from test_voip_triage import _c, _s
    assert vt.diagnose(_c(**{"in": _s(burst_ms=ms)})) == expect


@needs_tshark
def test_four_second_burst_in_long_call_is_loss_burst(tmp_path):
    # Probe lost-4s-long: 200 of 21000 packets (0.95 %), seq and timestamp advance together.
    n = 21000
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111).run(
        n, payload_fn=lambda i: TONE, drop=set(range(10000, 10200)))
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(n, payload_fn=lambda i: TONE)
    res = voip(tmp_path, write_pcap(tmp_path / "lb.pcap", out, inn), "--no-audio")
    v = only_verdict(res)
    assert "LOSS-BURST(4000ms)" in v and "PACKET-LOSS" not in v, v
    assert rows(res)[0].split()[6] == "4000", res.stdout


@needs_tshark
def test_short_burst_is_reported_but_not_flagged(tmp_path):
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111).run(
        1000, payload_fn=lambda i: TONE, drop=set(range(500, 505)))
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(1000, payload_fn=lambda i: TONE)
    res = voip(tmp_path, write_pcap(tmp_path / "sb.pcap", out, inn), "--no-audio")
    assert only_verdict(res) == "AUDIO-UNCHECKED(disabled)", res.stdout
    assert rows(res)[0].split()[6] == "100", res.stdout
