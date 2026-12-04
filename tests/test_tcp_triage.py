import shutil
from collections import defaultdict

import pytest
from conftest import load_cli
from pcaps import ACK, FIN, PSH, RST, SYN, FlowBuilder, write_pcap

tcp = load_cli("tcp-triage.py")

needs_tshark = pytest.mark.skipif(
    shutil.which("tshark") is None, reason="tshark not on PATH")


# --------------------------------------------------------------------------- #
# pure diagnosis logic (no tshark)                                            #
# --------------------------------------------------------------------------- #

def make_flow(**kw) -> "tcp.Flow":
    f = tcp.Flow("0")
    f.client = ("10.0.0.1", "50000")
    f.server = ("10.0.0.2", "80")
    for k, v in kw.items():
        setattr(f, k, v)
    return f


def test_healthy_flow_has_no_issues():
    f = make_flow(pkts=100, data_pkts=50, saw_syn=True, saw_synack=True, confirmed=True)
    assert tcp.diagnose(f, tcp.Thresholds()) == []


def test_retransmits_fire_above_threshold():
    f = make_flow(pkts=100, retransmits=5)
    assert any(i.startswith("RETRANSMITS(") for i in tcp.diagnose(f, tcp.Thresholds()))


def test_retransmits_quiet_below_threshold():
    f = make_flow(pkts=100, retransmits=1)  # 1% < 2% default
    assert not any(i.startswith("RETRANSMITS") for i in tcp.diagnose(f, tcp.Thresholds()))


def test_out_of_order_fires():
    f = make_flow(pkts=100, out_of_order=3)
    assert any(i.startswith("OUT-OF-ORDER(") for i in tcp.diagnose(f, tcp.Thresholds()))


def test_dup_acks_storm():
    f = make_flow(pkts=200, dup_acks=12)
    assert "DUP-ACKS(12)" in tcp.diagnose(f, tcp.Thresholds())


def test_window_stall():
    f = make_flow(pkts=50, zero_windows=3)
    assert "WINDOW-STALL(3)" in tcp.diagnose(f, tcp.Thresholds())


def test_keepalive_storm():
    f = make_flow(pkts=50, keepalives=15)
    assert "KEEPALIVE-STORM(15)" in tcp.diagnose(f, tcp.Thresholds())


def test_half_open():
    f = make_flow(pkts=10, saw_syn=True, saw_synack=False)
    assert "HALF-OPEN(no-synack)" in tcp.diagnose(f, tcp.Thresholds())


def test_half_open_and_slow_handshake_mutually_exclusive():
    f = make_flow(pkts=10, saw_syn=True, saw_synack=False)
    issues = tcp.diagnose(f, tcp.Thresholds())
    assert "HALF-OPEN(no-synack)" in issues
    assert not any(i.startswith("SLOW-HANDSHAKE") for i in issues)


def test_slow_handshake():
    f = make_flow(pkts=20, saw_syn=True, saw_synack=True, confirmed=True)
    f._syn_time = 0.0
    f._synack_time = 0.5  # 500ms
    assert any(i.startswith("SLOW-HANDSHAKE(") for i in tcp.diagnose(f, tcp.Thresholds()))


def test_fast_handshake_quiet():
    f = make_flow(pkts=20, saw_syn=True, saw_synack=True, confirmed=True)
    f._syn_time = 0.0
    f._synack_time = 0.010  # 10ms
    assert not any(i.startswith("SLOW-HANDSHAKE") for i in tcp.diagnose(f, tcp.Thresholds()))


def test_rst_mid_flow_needs_data():
    with_data = make_flow(pkts=20, data_pkts=5, saw_rst=True,
                          saw_syn=True, saw_synack=True, confirmed=True)
    assert "RST-MID-FLOW" in tcp.diagnose(with_data, tcp.Thresholds())
    # RST on a flow that never carried data (e.g. rejected connect) is not mid-flow
    no_data = make_flow(pkts=4, data_pkts=0, saw_rst=True,
                        saw_syn=True, saw_synack=True, confirmed=True)
    assert "RST-MID-FLOW" not in tcp.diagnose(no_data, tcp.Thresholds())


# --------------------------------------------------------------------------- #
# integration — synthesize a real pcap, run it through tshark                 #
# --------------------------------------------------------------------------- #

@needs_tshark
def test_clean_flow_is_good(tmp_path):
    fl = FlowBuilder(cport=50000)
    fl.handshake()
    seq = 1
    for _ in range(20):                       # plenty of clean data exchange
        fl.c2s(seq, 1, PSH | ACK, payload=b"x" * 100)
        seq += 100
        fl.s2c(1, seq, ACK)
    fl.c2s(seq, 1, FIN | ACK)
    pcap = write_pcap(tmp_path / "clean.pcap", fl)

    rows = tcp.tshark_fields(pcap, tcp.FIELDS, display_filter="tcp", multi=tcp.MULTI)
    flows = tcp.parse_flows(rows)
    assert len(flows) == 1
    f = next(iter(flows.values()))
    assert tcp.diagnose(f, tcp.Thresholds(min_packets=1)) == []
    assert tcp.is_private(f.client[0])


@needs_tshark
def test_retransmit_and_dupack_detected(tmp_path):
    fl = FlowBuilder(cport=50001)
    fl.handshake()
    fl.c2s(1, 1, PSH | ACK, payload=b"A" * 100)           # lost: never ACKed
    fl.c2s(1, 1, PSH | ACK, payload=b"A" * 100, dt=0.3)  # retransmit (same seq)
    for _ in range(12):                                   # ACK + dup-ack storm
        fl.s2c(1, 101, ACK)
    pcap = write_pcap(tmp_path / "retrans.pcap", fl)

    rows = tcp.tshark_fields(pcap, tcp.FIELDS, display_filter="tcp", multi=tcp.MULTI)
    f = next(iter(tcp.parse_flows(rows).values()))
    assert f.retransmits >= 1
    assert f.dup_acks >= 10
    issues = tcp.diagnose(f, tcp.Thresholds(min_packets=1))
    assert any(i.startswith("RETRANSMITS(") for i in issues)
    assert any(i.startswith("DUP-ACKS(") for i in issues)


@needs_tshark
def test_slow_handshake_detected(tmp_path):
    fl = FlowBuilder(cport=50002)
    fl.c2s(0, 0, SYN, dt=0.001)
    fl.s2c(0, 1, SYN | ACK, dt=0.400)   # 400ms to SYN/ACK
    fl.c2s(1, 1, ACK)
    for _ in range(8):
        fl.c2s(1, 1, PSH | ACK, payload=b"z" * 50)
    pcap = write_pcap(tmp_path / "slowhs.pcap", fl)

    rows = tcp.tshark_fields(pcap, tcp.FIELDS, display_filter="tcp", multi=tcp.MULTI)
    f = next(iter(tcp.parse_flows(rows).values()))
    assert f.handshake_ms is not None and f.handshake_ms > 300
    assert any(i.startswith("SLOW-HANDSHAKE(")
               for i in tcp.diagnose(f, tcp.Thresholds(min_packets=1)))


@needs_tshark
def test_half_open_detected(tmp_path):
    fl = FlowBuilder(cport=50003)
    for _ in range(5):                  # repeated SYN, no SYN/ACK ever
        fl.c2s(0, 0, SYN, dt=1.0)
    pcap = write_pcap(tmp_path / "halfopen.pcap", fl)

    rows = tcp.tshark_fields(pcap, tcp.FIELDS, display_filter="tcp", multi=tcp.MULTI)
    f = next(iter(tcp.parse_flows(rows).values()))
    assert f.saw_syn and not f.saw_synack
    assert "HALF-OPEN(no-synack)" in tcp.diagnose(f, tcp.Thresholds(min_packets=1))


@needs_tshark
def test_rst_mid_flow_detected(tmp_path):
    fl = FlowBuilder(cport=50004)
    fl.handshake()
    fl.c2s(1, 1, PSH | ACK, payload=b"q" * 100)
    fl.s2c(1, 101, ACK)
    fl.s2c(101, 101, RST)               # server resets after data
    pcap = write_pcap(tmp_path / "rst.pcap", fl)

    rows = tcp.tshark_fields(pcap, tcp.FIELDS, display_filter="tcp", multi=tcp.MULTI)
    f = next(iter(tcp.parse_flows(rows).values()))
    assert f.saw_rst and f.data_pkts > 0
    assert "RST-MID-FLOW" in tcp.diagnose(f, tcp.Thresholds(min_packets=1))


@needs_tshark
def test_two_independent_flows_parsed(tmp_path):
    a = FlowBuilder(cport=40001).handshake()
    b = FlowBuilder(cport=40002).handshake()
    for _ in range(10):
        a.c2s(1, 1, PSH | ACK, payload=b"a" * 50)
        b.c2s(1, 1, PSH | ACK, payload=b"b" * 50)
    pcap = write_pcap(tmp_path / "two.pcap", a, b)

    rows = tcp.tshark_fields(pcap, tcp.FIELDS, display_filter="tcp", multi=tcp.MULTI)
    flows = tcp.parse_flows(rows)
    assert len(flows) == 2


def test_flag_accepts_numeric_booleans():
    # older tshark builds print booleans as 1/0 rather than True/False
    from _common import flag
    assert flag("1") and flag("True") and not flag("0") and not flag("")


def test_half_open_reported_at_default_min_packets(tmp_path, capsys):
    fb = FlowBuilder(cport=50001, sport=443)
    for dt in (0.0, 1.0, 2.0, 4.0):           # SYN + 3 retries, never answered
        fb.c2s(0, 0, SYN, dt=dt)
    pcap = write_pcap(tmp_path / "ho.pcap", fb)
    summary = defaultdict(int)
    tcp.triage_pcap(pcap, tcp.Thresholds(), summary, None)
    assert "HALF-OPEN(no-synack)" in capsys.readouterr().out


def test_short_flows_below_min_packets_are_reported(tmp_path):
    import subprocess
    import sys

    from conftest import ROOT
    fb = FlowBuilder().handshake()
    pcap = write_pcap(tmp_path / "tiny.pcap", fb)
    res = subprocess.run([sys.executable, str(ROOT / "tcp-triage.py"), str(pcap)],
                         capture_output=True, text=True)
    assert "1 flow(s) below --min-packets=10 NOT analysed" in res.stdout
