"""TCP CLI fixtures for the findings of the Codex re-review of 6d2e9b1.

Each test rebuilds one concrete repro from the re-review. Principle under
test, now applied to stdout: anything that makes the analysis incomplete shows
on the row (UNKNOWN / AUDIO-UNCHECKED) or as an INCOMPLETE footer line, and the
footer never says GOOD over a run that lost data.
"""

import shutil

import pytest
from pcaps import (
    ACK,
    PSH,
    SYN,
    FlowBuilder,
    _tcp,
    ip_frame,
    write_pcap,
)
from test_cli_verdicts import (
    _Frames,
    only_verdict,
    run_cli,
)

pytestmark = pytest.mark.skipif(not shutil.which("tshark"), reason="needs tshark")


# --------------------------------------------------------------------------- #
# TCP and the footer                                                          #
# --------------------------------------------------------------------------- #


def tcp(tmp_path, pcap, *args):
    return run_cli(tmp_path, "tcp-triage.py", pcap, "--min-packets", "1", *args)


def _flow_with_data(fl, n=12):
    seq = 1
    for _ in range(n):
        fl.c2s(seq, 1, PSH | ACK, payload=b"x" * 100)
        seq += 100
        fl.s2c(1, seq, ACK)
    return fl, seq


def test_window_updates_are_not_capture_duplicates(tmp_path):
    fl, seq = _flow_with_data(FlowBuilder().handshake())
    for w in (5000, 0, 5000):
        fl.c2s(seq, 1, ACK, window=w, dt=0.0001)
    v = only_verdict(tcp(tmp_path, write_pcap(tmp_path / "w.pcap", fl)))
    assert "CAPTURE-DUPLICATES" not in v and "WINDOW-STALL" in v, v


def test_final_ack_must_acknowledge_synack_plus_one(tmp_path):
    fl = FlowBuilder()
    fl.c2s(0, 0, SYN)
    fl.s2c(5000, 1, SYN | ACK)
    fl.c2s(1, 5000, ACK)
    v = only_verdict(tcp(tmp_path, write_pcap(tmp_path / "a.pcap", fl)))
    assert "HALF-OPEN(unconfirmed)" in v, v


def test_ipv6_tcp_endpoints_are_shown(tmp_path):
    fl = _Frames()
    c, s = "fd00::1", "fd00::2"
    t = 0.0
    for src, dst, sp, dp, sq, ak, fg in (
        (c, s, 50000, 80, 0, 0, SYN),
        (s, c, 80, 50000, 0, 1, SYN | ACK),
        (c, s, 50000, 80, 1, 1, ACK),
    ):
        t += 0.001
        fl.frames.append((t, ip_frame(src, dst, _tcp(sp, dp, sq, ak, fg), 6)))
    res = tcp(tmp_path, write_pcap(tmp_path / "v6.pcap", fl))
    assert "fd00::1" in res.stdout and "fd00::2" in res.stdout, res.stdout


def test_truncated_capture_shows_incomplete_on_stdout(tmp_path):
    fl, _ = _flow_with_data(FlowBuilder().handshake())
    pcap = write_pcap(tmp_path / "cut.pcap", fl)
    pcap.write_bytes(pcap.read_bytes()[:-30])
    res = tcp(tmp_path, pcap)
    assert res.returncode == 0, res.stderr
    assert "INCOMPLETE" in res.stdout, res.stdout
    footer_line = next(
        ln for ln in res.stdout.splitlines() if ln.startswith("=== ") and "flow" in ln
    )
    assert "GOOD" not in footer_line, footer_line
