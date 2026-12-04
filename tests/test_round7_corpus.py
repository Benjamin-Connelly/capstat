"""Fixtures for the round 7 findings on the extended public corpus.

1. RFC 4733 end-of-event packets repeat their sequence number by design
   (Forensic_challenge_4.pcap: 60 repeats over 30 real gaps). Loss counts
   unique sequence numbers, so the repeats neither add to loss nor hide it;
   tshark counts them as received and read that stream's 30 lost packets as
   -30.
2. WebRTC media multiplexed on a STUN/TURN port (voip-capture-01.pcapng,
   port 3478) read as a SIP call. It is now marked UNKNOWN(stun-turn-port).
"""

import shutil

import pytest
from conftest import load_cli
from pcaps import RtpStream, dtmf_event, ulaw_tone, write_pcap
from test_cli_verdicts import FAR, PHONE, rows, voip

vt = load_cli("voip-triage.py")
needs_tshark = pytest.mark.skipif(not shutil.which("tshark"), reason="needs tshark")

PT_EVENT = 101


def _dtmf_call(drop=()):
    """300 PCMU packets out with three DTMF events, each end packet sent 3
    times; `drop` removes audio packet indexes (real loss)."""
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111)
    seq = 1000
    for k in range(300):
        if k in (60, 140, 220):
            out.pt = PT_EVENT
            seq = dtmf_event(out, k * 0.02, seq, 160 * k)
            out.pt = 0
        if k not in drop:
            out.packet(k * 0.02 + 0.13, seq, 160 * k, ulaw_tone(160, 160 * k))
        seq += 1
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222).run(300)
    return out, inn


def _loss(res):
    return float(rows(res)[0].split()[3])


@needs_tshark
def test_repeated_event_end_packets_are_not_loss(tmp_path):
    res = voip(tmp_path, write_pcap(tmp_path / "dtmf.pcap", *_dtmf_call()), "--no-audio")
    assert _loss(res) == 0.0, res.stdout
    assert "PACKET-LOSS" not in res.stdout, res.stdout


@needs_tshark
def test_repeated_event_end_packets_do_not_hide_loss(tmp_path):
    # 6 audio packets lost, 6 repeated end packets: a raw count nets to zero.
    drop = (30, 31, 100, 180, 250, 251)
    res = voip(tmp_path, write_pcap(tmp_path / "dtmf-loss.pcap", *_dtmf_call(drop)),
               "--no-audio")
    assert _loss(res) == pytest.approx(6 / 318 * 100, abs=0.01), res.stdout
    assert "PACKET-LOSS(1.9%)" in res.stdout, res.stdout


def test_event_end_repeats_counted_once_in_metrics():
    pk, seq = [], 1000
    for k in range(100):
        if k == 50:
            for r in range(3):           # end packet x3, one sequence number
                pk.append((k * 0.02 + r * 1e-4, seq, 160 * k, PT_EVENT))
            seq += 1
        pk.append((k * 0.02 + 0.01, seq, 160 * k, 0))
        seq += 1
    st = vt.stream_metrics(pk, {**vt.STATIC_PT, PT_EVENT: ("TELEPHONE-EVENT", 8000)})
    assert st["pkts"] == 101 and st["lost"] == 0 and st["dups"] == 2, st


@needs_tshark
@pytest.mark.parametrize("port", [3478, 5349])
def test_rtp_on_stun_turn_port_without_stun_is_not_marked(tmp_path, port):
    out = RtpStream(PHONE, 52364, FAR, port, 0x1111).run(300)
    inn = RtpStream(FAR, port, PHONE, 52364, 0x2222).run(300)
    res = voip(tmp_path, write_pcap(tmp_path / "turn.pcap", out, inn), "--no-audio")
    # Round 8: no STUN on the 5-tuple, so the port alone no longer marks it.
    assert rows(res) and "stun-turn-port" not in res.stdout, res.stdout + res.stderr


@needs_tshark
def test_media_on_other_port_is_not_marked(tmp_path):
    out = RtpStream(PHONE, 52364, FAR, 3479, 0x1111).run(300)
    inn = RtpStream(FAR, 3479, PHONE, 52364, 0x2222).run(300)
    res = voip(tmp_path, write_pcap(tmp_path / "rtp.pcap", out, inn), "--no-audio")
    assert "stun-turn-port" not in res.stdout, res.stdout
