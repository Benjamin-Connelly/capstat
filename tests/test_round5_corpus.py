"""Fixtures for the three wrong results the public-corpus run found on beta.1.

1. An RTP timestamp re-anchored mid-stream (sequence continuous) read as a
   43 s GAP and inflated jitter (FAX-Call-t38-CA-TDM-SIP-FB-1.pcap).
2. A DNS query answered only after a 5 s retransmit read as GOOD
   (dns-icmp.pcapng).
3. RFC 4733 telephone-event packets entered the jitter estimate with the
   audio clock and inflated it (SIP_DTMF2.cap).
"""

import shutil

import pytest
from conftest import load_cli
from pcaps import DnsBuilder, RtpStream, ulaw_tone, write_pcap
from test_cli_verdicts import CLIENT, FAR, PHONE, _dns_row, dns_cli, only_verdict, rows, voip

vt = load_cli("voip-triage.py")
dns = load_cli("dns-triage.py")
needs_tshark = pytest.mark.skipif(not shutil.which("tshark"), reason="needs tshark")

PT_EVENT = 101
EVENT_PTS = {**vt.STATIC_PT, PT_EVENT: ("TELEPHONE-EVENT", 8000)}


def _pkts(n=300, ts_fn=None, pt_fn=None):
    """[(time, seq, rtp_timestamp, pt)] of a steady 20 ms PCMU stream."""
    ts_fn = ts_fn or (lambda i: 160 * i)
    pt_fn = pt_fn or (lambda i: 0)
    return [(i * 0.02, 1000 + i, ts_fn(i) & 0xFFFFFFFF, pt_fn(i)) for i in range(n)]


def _reset_ts(i):
    """347200 -> 0 at packet 150, sequence continuous (B2BUA re-anchor)."""
    return 347200 - 160 * (150 - i) if i < 150 else 160 * (i - 150)


def _event_ts(i):
    """35 telephone-event packets (100-134) carry the event start timestamp."""
    return 160 * 100 if 100 <= i < 135 else 160 * i


def _event_pt(i):
    return PT_EVENT if 100 <= i < 135 else 0


# --------------------------------------------------------------------------- #
# 1. RTP timestamp re-anchor                                                  #
# --------------------------------------------------------------------------- #


def test_timestamp_reset_with_continuous_seq_is_not_a_gap():
    st = vt.stream_metrics(_pkts(ts_fn=_reset_ts), vt.STATIC_PT)
    # GAP is arrival time: the reset pair counts its one 20 ms packet interval.
    assert st["gap_ms"] < 20.5, st["gap_ms"]
    assert st["mean_jitter"] < 0.5 and st["max_jitter"] < 0.5, st
    assert st["ts_resets"] == 1 and st["lost"] == 0


def test_timestamp_leap_forward_is_not_jitter():
    st = vt.stream_metrics(
        _pkts(ts_fn=lambda i: 160 * i + (8000 * 60 if i >= 150 else 0)), vt.STATIC_PT
    )
    assert st["mean_jitter"] < 0.5 and st["max_jitter"] < 0.5, st
    assert st["ts_resets"] == 1


def test_sender_pause_is_not_a_timestamp_reset():
    # Timestamp and arrival both advance 2 s: silence suppression, not a re-anchor.
    pk = [
        (t + (2.0 if i >= 150 else 0.0), s, ts + (16000 if i >= 150 else 0), p)
        for i, (t, s, ts, p) in enumerate(_pkts())
    ]
    st = vt.stream_metrics(pk, vt.STATIC_PT)
    assert st["ts_resets"] == 0 and st["gap_ms"] < 1.0, st


def test_reordered_packet_is_not_a_timestamp_reset():
    pk = _pkts()
    pk[100], pk[101] = (pk[100][0], *pk[101][1:]), (pk[101][0], *pk[100][1:])
    st = vt.stream_metrics(pk, vt.STATIC_PT)
    assert st["ts_resets"] == 0 and st["lost"] == 0, st


@needs_tshark
def test_timestamp_reset_call_has_no_gap_verdict(tmp_path):
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111)
    for i in range(300):
        out.packet(i * 0.02, 1000 + i, _reset_ts(i), ulaw_tone(160, 160 * i))
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(300)
    v = only_verdict(voip(tmp_path, write_pcap(tmp_path / "ts.pcap", out, inn), "--no-audio"))
    assert v == "AUDIO-UNCHECKED(disabled)", v


# --------------------------------------------------------------------------- #
# 3. telephone-event payloads stay out of jitter                              #
# --------------------------------------------------------------------------- #


def test_dtmf_events_do_not_inflate_jitter():
    st = vt.stream_metrics(_pkts(ts_fn=_event_ts, pt_fn=_event_pt), EVENT_PTS)
    assert st["pt"] == "PCMU" and st["pkts"] == 300
    assert st["mean_jitter"] < 0.01 and st["max_jitter"] < 0.01, st
    assert st["gap_ms"] < 20.5, st          # one packet interval, no stall


def test_unmapped_minority_pt_stays_out_of_jitter():
    # No SDP: PT 101 has no known clock, so it can't be timed with PCMU's.
    st = vt.stream_metrics(_pkts(ts_fn=_event_ts, pt_fn=_event_pt), vt.STATIC_PT)
    assert st["mean_jitter"] < 0.01, st


def test_same_clock_codec_switch_still_counts():
    # PCMU -> PCMA mid-stream: both 8000 Hz audio, a stall after the switch is a gap.
    pk = _pkts(pt_fn=lambda i: 8 if i >= 150 else 0)
    pk = [(t + (0.5 if i >= 200 else 0.0), s, ts, p) for i, (t, s, ts, p) in enumerate(pk)]
    st = vt.stream_metrics(pk, vt.STATIC_PT)
    assert 499.0 < st["gap_ms"] < 501.0, st


@needs_tshark
def test_dtmf_call_is_good(tmp_path):
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111)
    for i in range(300):
        out.pt = _event_pt(i)
        out.packet(i * 0.02, 1000 + i, _event_ts(i), ulaw_tone(160, 160 * i))
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(300)
    res = voip(tmp_path, write_pcap(tmp_path / "dtmf.pcap", out, inn), "--no-audio")
    assert only_verdict(res) == "AUDIO-UNCHECKED(disabled)", res.stdout + res.stderr
    assert float(rows(res)[0].split()[5]) == 0.0, res.stdout   # jitms


# --------------------------------------------------------------------------- #
# 2. DNS answered only after a retransmit                                     #
# --------------------------------------------------------------------------- #


def test_one_answered_retry_flags_retries():
    c = dns.Client(queries=6, responses=5, retries=1, answered_after_retry=1)
    assert "RETRIES(1)" in dns.diagnose(c, dns.Thresholds())


def test_one_unanswered_retry_stays_under_threshold():
    c = dns.Client(queries=6, responses=5, retries=1)
    assert not any(i.startswith("RETRIES") for i in dns.diagnose(c, dns.Thresholds()))


@needs_tshark
def test_answer_after_retransmit_is_retries_and_slow(tmp_path):
    b = DnsBuilder(CLIENT, "10.0.0.53")
    b.query(0x528E, "slow.example")
    b.query(0x528E, "slow.example", dt=5.001)
    b.response(0x528E, "slow.example", answers=[(300, "192.0.2.1")], dt=0.006)
    for txn in range(1, 5):
        b.query(txn, f"h{txn}.example")
        b.response(txn, f"h{txn}.example", answers=[(300, "192.0.2.1")], dt=0.005)
    v = _dns_row(dns_cli(tmp_path, write_pcap(tmp_path / "rt.pcap", b), "--min-queries", "1"))
    assert "RETRIES(1)" in v and "SLOW-RESOLUTION(5007ms)" in v, v
    assert "NO-RESPONSE" not in v, v
