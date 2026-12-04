"""Fixtures for the beta.2 Codex check: bursts measured at their own ptime.

1. The burst estimator subtracted the timestamp step into the last packet
   before a run. At a talkspurt onset that step holds the intentional
   silence, and after a ptime switch it is the old packet time: ten 20 ms
   packets lost right after a 300 ms silence read 0 ms (GOOD), after a 30 to
   20 ms switch 190 ms (GOOD), and one lost onset packet a false 320 ms. A
   run's audio is now missing packets times the packet time of the packets
   right after it (else right before it, else the stream's modal step),
   never a step across the run.
2. Opus SDP with usedtx=1 in a=fmtp signals silence suppression, so its
   pauses are not marked unexpected.
3. The footer headline says how many calls have GAP or LOSS findings apart
   from PAUSE-only calls.

Built from the probe shapes in the check, not copied captures.
"""

import shutil

import pytest
from conftest import load_cli
from pcaps import RtpStream, ulaw_tone, write_pcap
from test_cli_verdicts import FAR, PHONE, _Frames, _sdp, _sip, footer, rows, voip

import _common

vt = load_cli("voip-triage.py")
needs_tshark = pytest.mark.skipif(not shutil.which("tshark"), reason="needs tshark")

CUT = 200


def _talk(n=400, pause=0, switch=False, lost=(), rate=8, pt=0):
    """[(time, seq, ts, pt)]: 20 ms packets (30 ms before CUT with `switch`),
    `pause` ms of sender silence before packet CUT, `lost` never arrive."""
    out, elapsed = [], 0
    for i in range(n):
        if i == CUT:
            elapsed += pause
        if i not in lost:
            out.append((0.1 + elapsed / 1000, 1000 + i, elapsed * rate, pt))
        elapsed += 30 if switch and i < CUT else 20
    return out


def _burst(pkts):
    st = vt.stream_metrics(pkts, vt.STATIC_PT)
    return st["burst_pkts"], st["burst_ms"], st["burst_unknown"]


# --------------------------------------------------------------------------- #
# 1. Burst audio = missing packets x the burst's own packet time              #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "kw",
    [
        pytest.param({"pause": 300, "lost": range(CUT + 1, CUT + 11)}, id="dtx-300ms-10-lost"),
        pytest.param(
            {"pause": 300, "lost": range(CUT + 2, CUT + 12)}, id="dtx-300ms-10-lost-later"
        ),
        pytest.param({"switch": True, "lost": range(CUT + 1, CUT + 11)}, id="30to20-then-10-lost"),
        pytest.param({"switch": True, "lost": range(CUT + 2, CUT + 12)}, id="30to20-10-lost-later"),
        pytest.param({"lost": range(CUT + 1, CUT + 11)}, id="fixed-20ms-10-lost"),
        pytest.param({"pause": 300, "lost": range(CUT, CUT + 10)}, id="dtx-300ms-onset-10-lost"),
    ],
)
def test_ten_lost_20ms_packets_are_200ms(kw):
    run, ms, unknown = _burst(_talk(**kw))
    assert run == 10 and abs(ms - 200.0) < 0.01 and not unknown, (run, ms)


def test_one_lost_onset_packet_is_20ms_not_the_silence():
    run, ms, _ = _burst(_talk(pause=300, lost={CUT}))
    assert run == 1 and abs(ms - 20.0) < 0.01, (run, ms)


def test_no_step_after_falls_back_to_the_step_before():
    # The run ends at the last packet but one: nothing follows the packet after it.
    run, ms, _ = _burst(_talk(n=300, switch=False, lost=range(289, 299)))
    assert run == 10 and abs(ms - 200.0) < 0.01, (run, ms)


def test_no_step_either_side_falls_back_to_the_modal_step():
    # Packets CUT-2 and CUT+11 are lost too: no step touches the run's ends.
    lost = {CUT - 2, CUT + 11} | set(range(CUT, CUT + 10))
    pkts = _talk(lost=lost)
    st = vt.stream_metrics(pkts, vt.STATIC_PT)
    assert st["burst_pkts"] == 10 and abs(st["burst_ms"] - 200.0) < 0.01, st


def test_modal_not_median_packet_time():
    # Steps 40% 20 ms, 30% 30 ms, 30% 40 ms (median 30), the run isolated.
    pkts, elapsed = [], 0
    lost = {298, 311} | set(range(300, 310))
    for i in range(500):
        if i not in lost:
            pkts.append((0.1 + elapsed / 1000, 1000 + i, elapsed * 8, 0))
        elapsed += 20 if i % 10 < 4 else 30 if i % 10 < 7 else 40
    st = vt.stream_metrics(pkts, vt.STATIC_PT)
    assert abs(st["burst_ms"] - 200.0) < 0.01, st


def test_unknown_clock_keeps_arrival_time_and_question_mark():
    run, ms, unknown = _burst(_talk(pt=96, lost=range(CUT + 1, CUT + 11)))
    assert run == 10 and unknown and abs(ms - 200.0) < 0.01, (run, ms)


# --------------------------------------------------------------------------- #
# 2. usedtx=1 is signalled silence suppression                                #
# --------------------------------------------------------------------------- #


def _opus_sdp(ip, port, fmtp):
    return (
        f"v=0\no=- 1 1 IN IP4 {ip}\ns=-\nc=IN IP4 {ip}\nt=0 0\n"
        f"m=audio {port} RTP/AVP 111\na=rtpmap:111 opus/48000/2\n{fmtp}"
    )


@pytest.mark.parametrize(
    "fmtp,want",
    [
        ("a=fmtp:111 minptime=10;usedtx=1\n", True),
        ("a=fmtp:111 useinbandfec=1; usedtx=1\n", True),
        ("a=fmtp:111 USEDTX=1\n", True),
        ("a=fmtp:111 minptime=10;usedtx=0\n", False),
        ("a=fmtp:111 minptime=10;useinbandfec=1\n", False),
    ],
)
def test_usedtx_counts_as_silence_suppression(fmtp, want):
    assert vt.sdp_silence_supp(_opus_sdp("10.0.0.5", 20000, fmtp)) == {("10.0.0.5", 20000): want}


# --------------------------------------------------------------------------- #
# 3. Footer: GAP or LOSS apart from PAUSE-only                                #
# --------------------------------------------------------------------------- #


def test_footer_splits_gap_or_loss_from_pause_only(capsys):
    _common.INCOMPLETE.clear()
    summary = {
        "GOOD": 2,
        "PAUSE(600ms)": 3,
        "GAP(900ms)": 1,
        "LOSS-BURST(200ms),PAUSE(700ms)": 1,
        "PACKET-LOSS(3.0%)": 1,
        "ONE-WAY": 1,
        "PAUSE(600ms),UNKNOWN(stun-turn-port)": 1,
        "UNKNOWN(jitter:clock-rate)": 1,
    }
    vt.print_footer(summary, "call", "=== hdr ===", **vt.FOOTER_SPLIT)
    head = capsys.readouterr().out.splitlines()[1]
    assert (
        "2 GOOD, 8 with findings (3 with GAP or LOSS findings, 4 PAUSE only), 1 can't tell"
    ) in head, head


def test_footer_without_findings_is_unchanged(capsys):
    _common.INCOMPLETE.clear()
    vt.print_footer({"GOOD": 1}, "call", "=== hdr ===", **vt.FOOTER_SPLIT)
    assert "1 GOOD, 0 with findings, 0 can't tell" in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# CLI: the two blocking probes, the false 320 ms and the Opus pause           #
# --------------------------------------------------------------------------- #


def _call(tmp_path, name, *, pause=0, lost=(), switch=False, opus=False):
    pt, rate = (111, 48) if opus else (0, 8)
    out = RtpStream(PHONE, 20000, FAR, 30000, 0x1111, pt=pt)
    inn = RtpStream(FAR, 30000, PHONE, 20000, 0x2222, pt=pt)
    sig = _Frames()
    for k, (src, dst, port) in enumerate(((PHONE, FAR, 20000), (FAR, PHONE, 30000))):
        if opus:
            sdp = _opus_sdp(src, port, "a=fmtp:111 minptime=10;usedtx=1\n")
        else:
            sdp = _sdp(src, port, "RTP/AVP", "a=silenceSupp:on - - - -\n")
        first = f"INVITE sip:b@{FAR} SIP/2.0" if not k else "SIP/2.0 200 OK"
        _sip(sig, 0.02 + k * 0.02, src, dst, first, sdp)
    elapsed = 0
    for i in range(400):
        if i == CUT:
            elapsed += pause
        dur = 30 if switch and i < CUT else 20
        payload = bytes.fromhex("f8fffe") if opus else ulaw_tone(dur * 8, elapsed * 8)
        if i not in lost:
            out.packet(0.1 + elapsed / 1000, 1000 + i, elapsed * rate, payload)
        elapsed += dur
    for i in range(elapsed // 20):
        payload = bytes.fromhex("f8fffe") if opus else ulaw_tone(160, i * 160)
        inn.packet(0.1 + i * 0.02, 1000 + i, i * 20 * rate, payload)
    return write_pcap(tmp_path / f"{name}.pcap", sig, out, inn)


def _phone_verdict(res):
    (row,) = [r for r in rows(res) if r.split()[0].startswith(PHONE + ":")]
    return row.split()[-1]


@needs_tshark
@pytest.mark.parametrize(
    "kw",
    [
        pytest.param({"pause": 300, "lost": range(CUT + 1, CUT + 11)}, id="dtx-300ms-10-lost"),
        pytest.param({"switch": True, "lost": range(CUT + 1, CUT + 11)}, id="30to20-then-10-lost"),
    ],
)
def test_cli_blocking_probes_flag_200ms(tmp_path, kw):
    res = voip(tmp_path, str(_call(tmp_path, "probe", **kw)))
    assert "LOSS-BURST(200ms)" in _phone_verdict(res), res.stdout


@needs_tshark
def test_cli_one_lost_onset_packet_is_no_burst(tmp_path):
    res = voip(tmp_path, str(_call(tmp_path, "onset", pause=300, lost={CUT})))
    assert "LOSS-BURST" not in res.stdout, res.stdout


@needs_tshark
def test_cli_opus_usedtx_pause_is_expected(tmp_path):
    res = voip(tmp_path, str(_call(tmp_path, "opus", pause=600, opus=True)))
    v = _phone_verdict(res)
    assert v.startswith("PAUSE(") and "unexpected" not in v, res.stdout
    assert "(0 with GAP or LOSS findings, 1 PAUSE only)" in footer(res), footer(res)


def _switch(old, new, lost, at=CUT, n=400):
    """`old` ms packets before index `at`, `new` ms from it; `lost` never arrive."""
    out, elapsed = [], 0
    for i in range(n):
        if i not in lost:
            out.append((0.1 + elapsed / 1000, 1000 + i, elapsed * 8, 0))
        elapsed += old if i < at else new
    return out


@pytest.mark.parametrize(
    "old,new,lost,want",
    [
        # Round 7 probes: the run sits just before the switch, at the old ptime.
        pytest.param(20, 10, range(CUT - 10, CUT), 200.0, id="20to10-10-lost-before"),
        pytest.param(30, 20, range(CUT - 7, CUT), 210.0, id="30to20-7-lost-before"),
        pytest.param(60, 20, range(CUT - 4, CUT), 240.0, id="60to20-4-lost-before"),
        pytest.param(10, 20, range(CUT, CUT + 10), 200.0, id="10to20-10-lost-after"),
        pytest.param(20, 30, range(CUT, CUT + 7), 210.0, id="20to30-7-lost-after"),
    ],
)
def test_switch_at_the_run_takes_the_ptime_the_timestamps_fit(old, new, lost, want):
    st = vt.stream_metrics(_switch(old, new, set(lost)), vt.STATIC_PT)
    assert abs(st["burst_ms"] - want) < 0.01, st["burst_ms"]
