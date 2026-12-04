import shutil

import pytest
from conftest import load_cli
from pcaps import DnsBuilder, write_pcap

dns = load_cli("dns-triage.py")

needs_tshark = pytest.mark.skipif(
    shutil.which("tshark") is None, reason="tshark not on PATH")


# --------------------------------------------------------------------------- #
# pure logic                                                                  #
# --------------------------------------------------------------------------- #

def test_ttl_has_zero():
    assert dns._ttl_has_zero("0")
    assert dns._ttl_has_zero("300,0")
    assert not dns._ttl_has_zero("300")
    assert not dns._ttl_has_zero("")


def test_healthy_client_good():
    c = dns.Client(queries=10, responses=10)
    assert dns.diagnose(c, dns.Thresholds()) == []


def test_no_response_fires():
    c = dns.Client(queries=10, responses=5)
    c.unanswered = 3
    assert "NO-RESPONSE(3)" in dns.diagnose(c, dns.Thresholds())


def test_no_response_quiet_below_min():
    c = dns.Client(queries=10, responses=9)
    c.unanswered = 1   # < default min 2
    assert not any(i.startswith("NO-RESPONSE") for i in dns.diagnose(c, dns.Thresholds()))


def test_slow_resolution():
    c = dns.Client(queries=10, responses=10, slow_max_ms=800.0)
    assert any(i.startswith("SLOW-RESOLUTION(") for i in dns.diagnose(c, dns.Thresholds()))


def test_nxdomain_spike():
    c = dns.Client(queries=10, responses=10, nxdomain=5)
    assert any(i.startswith("NXDOMAIN-SPIKE(") for i in dns.diagnose(c, dns.Thresholds()))


def test_nxdomain_quiet_when_few():
    c = dns.Client(queries=10, responses=10, nxdomain=1)  # below nxdomain_min
    assert not any(i.startswith("NXDOMAIN-SPIKE") for i in dns.diagnose(c, dns.Thresholds()))


def test_servfail():
    c = dns.Client(queries=10, responses=10, servfail=3)
    assert any(i.startswith("SERVFAIL(") for i in dns.diagnose(c, dns.Thresholds()))


def test_short_ttl():
    c = dns.Client(queries=10, responses=10, short_ttl=4)
    assert "SHORT-TTL(4)" in dns.diagnose(c, dns.Thresholds())


def test_recursion_denied():
    c = dns.Client(queries=10, responses=10, rd_denied=2)
    assert "RECURSION-DESIRED-DENIED(2)" in dns.diagnose(c, dns.Thresholds())


def test_truncated_no_retry_fires_without_tcp():
    c = dns.Client(queries=10, responses=10)
    c.truncated.append(["10.0.0.53", ("big.com", "1", "1"), 0.0, False])
    assert "TRUNCATED-NO-RETRY(1)" in dns.diagnose(c, dns.Thresholds())


def test_truncated_suppressed_by_tcp_retry():
    c = dns.Client(queries=10, responses=10)
    c.truncated.append(["10.0.0.53", ("big.com", "1", "1"), 0.0, True])  # retried
    assert not any(i.startswith("TRUNCATED-NO-RETRY") for i in dns.diagnose(c, dns.Thresholds()))


# --------------------------------------------------------------------------- #
# integration — real DNS pcaps through tshark                                 #
# --------------------------------------------------------------------------- #

@needs_tshark
def test_clean_resolution_is_good(tmp_path):
    b = DnsBuilder()
    for i in range(8):
        b.query(0x100 + i, f"host{i}.example.com")
        b.response(0x100 + i, f"host{i}.example.com",
                   answers=[(300, "1.2.3.4")], dt=0.010)
    pcap = write_pcap(tmp_path / "clean.pcap", b)

    rows = dns.tshark_fields(pcap, dns.FIELDS, display_filter="dns", multi=dns.MULTI)
    clients = dns.parse_packets(rows)
    assert len(clients) == 1
    c = next(iter(clients.values()))
    assert c.queries == 8 and c.responses == 8 and c.no_response == 0
    assert dns.diagnose(c, dns.Thresholds(min_queries=1)) == []


@needs_tshark
def test_no_response_detected(tmp_path):
    b = DnsBuilder()
    for i in range(6):
        b.query(0x200 + i, f"q{i}.example.com")
        if i < 3:                       # only half answered
            b.response(0x200 + i, f"q{i}.example.com",
                       answers=[(300, "1.2.3.4")], dt=0.010)
    pcap = write_pcap(tmp_path / "norsp.pcap", b)

    rows = dns.tshark_fields(pcap, dns.FIELDS, display_filter="dns", multi=dns.MULTI)
    c = next(iter(dns.parse_packets(rows).values()))
    assert c.no_response == 3
    assert any(i.startswith("NO-RESPONSE(")
               for i in dns.diagnose(c, dns.Thresholds(min_queries=1)))


@needs_tshark
def test_nxdomain_servfail_ttl_slow_detected(tmp_path):
    b = DnsBuilder()
    b.query(0x301, "good.com").response(0x301, "good.com",
                                        answers=[(300, "1.2.3.4")], dt=0.010)
    b.query(0x302, "nope1.com").response(0x302, "nope1.com", rcode=3, dt=0.010)
    b.query(0x303, "nope2.com").response(0x303, "nope2.com", rcode=3, dt=0.010)
    b.query(0x304, "broke.com").response(0x304, "broke.com", rcode=2, dt=0.010)
    b.query(0x305, "ttl0.com").response(0x305, "ttl0.com",
                                        answers=[(0, "9.9.9.9")], dt=0.010)
    b.query(0x306, "slow.com").response(0x306, "slow.com",
                                        answers=[(300, "1.1.1.1")], dt=0.800)
    pcap = write_pcap(tmp_path / "mixed.pcap", b)

    rows = dns.tshark_fields(pcap, dns.FIELDS, display_filter="dns", multi=dns.MULTI)
    c = next(iter(dns.parse_packets(rows).values()))
    assert c.nxdomain == 2 and c.servfail == 1 and c.short_ttl == 1
    assert c.slow_max_ms > 500
    issues = dns.diagnose(c, dns.Thresholds(min_queries=1, no_response_min=99))
    assert any(i.startswith("NXDOMAIN-SPIKE(") for i in issues)
    assert any(i.startswith("SERVFAIL(") for i in issues)
    assert any(i.startswith("SHORT-TTL(") for i in issues)
    assert any(i.startswith("SLOW-RESOLUTION(") for i in issues)


@needs_tshark
def test_recursion_denied_detected(tmp_path):
    b = DnsBuilder()
    for i in range(5):
        b.query(0x400 + i, f"r{i}.com", rd=True)
        b.response(0x400 + i, f"r{i}.com", ra=False, dt=0.010)  # RD set, RA clear
    pcap = write_pcap(tmp_path / "rd.pcap", b)

    rows = dns.tshark_fields(pcap, dns.FIELDS, display_filter="dns", multi=dns.MULTI)
    c = next(iter(dns.parse_packets(rows).values()))
    assert c.rd_denied == 5
    assert any(i.startswith("RECURSION-DESIRED-DENIED(")
               for i in dns.diagnose(c, dns.Thresholds(min_queries=1)))


@needs_tshark
def test_truncated_no_retry_detected(tmp_path):
    b = DnsBuilder()
    for i in range(5):
        b.query(0x500 + i, f"t{i}.com")
        b.response(0x500 + i, f"t{i}.com", tc=True, dt=0.010)   # truncated, UDP only
    pcap = write_pcap(tmp_path / "trunc.pcap", b)

    rows = dns.tshark_fields(pcap, dns.FIELDS, display_filter="dns", multi=dns.MULTI)
    c = next(iter(dns.parse_packets(rows).values()))
    assert c.truncated_no_retry == 5
    assert any(i.startswith("TRUNCATED-NO-RETRY(")
               for i in dns.diagnose(c, dns.Thresholds(min_queries=1)))


@needs_tshark
def test_two_clients_separated(tmp_path):
    a = DnsBuilder(client_ip="10.0.0.5", cport=40000)
    d = DnsBuilder(client_ip="10.0.0.6", cport=41000)
    for i in range(5):
        a.query(0x600 + i, f"a{i}.com").response(0x600 + i, f"a{i}.com",
                                                 answers=[(300, "1.2.3.4")], dt=0.010)
        d.query(0x700 + i, f"d{i}.com").response(0x700 + i, f"d{i}.com", rcode=3, dt=0.010)
    pcap = write_pcap(tmp_path / "two.pcap", a, d)

    rows = dns.tshark_fields(pcap, dns.FIELDS, display_filter="dns", multi=dns.MULTI)
    clients = dns.parse_packets(rows)
    assert set(clients) == {"10.0.0.5", "10.0.0.6"}
    assert clients["10.0.0.6"].nxdomain == 5


def test_clients_below_min_queries_are_reported(tmp_path):
    import subprocess
    import sys

    from conftest import ROOT
    b = DnsBuilder().query(1, "a.example").query(2, "b.example")   # 2 < 5, unanswered
    pcap = write_pcap(tmp_path / "few.pcap", b)
    res = subprocess.run([sys.executable, str(ROOT / "dns-triage.py"), str(pcap)],
                         capture_output=True, text=True)
    assert "1 client(s) below --min-queries=5 NOT analysed" in res.stdout
