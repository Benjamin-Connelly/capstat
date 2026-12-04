"""DNS CLI fixtures for the findings of the Codex re-review of 6d2e9b1.

Each test rebuilds one concrete repro from the re-review. Principle under
test, now applied to stdout: anything that makes the analysis incomplete shows
on the row (UNKNOWN / AUDIO-UNCHECKED) or as an INCOMPLETE footer line, and the
footer never says GOOD over a run that lost data.
"""

import shutil
import struct

import pytest
from pcaps import (
    ACK,
    PSH,
    QR,
    RA,
    RD,
    DnsBuilder,
    FlowBuilder,
    dns_message,
    write_pcap,
)
from test_cli_verdicts import (
    CLIENT,
    _dns_row,
    dns_cli,
    rows,
)
from test_round3_voip import _tunnel

pytestmark = pytest.mark.skipif(not shutil.which("tshark"), reason="needs tshark")


# --------------------------------------------------------------------------- #
# DNS                                                                         #
# --------------------------------------------------------------------------- #

RESOLVER = "10.0.0.53"


def _tcp_exchange(txns, *, answer=True, together=False, cport=45000, t0=0.0):
    fl = FlowBuilder(CLIENT, RESOLVER, cport=cport, sport=53)
    fl.t = t0
    fl.handshake()
    cseq = sseq = 1
    replies = []
    for txn, name in txns:
        q = dns_message(txn, RD, name)
        fl.c2s(cseq, sseq, PSH | ACK, payload=struct.pack("!H", len(q)) + q)
        cseq += len(q) + 2
        if not answer:
            continue
        r = dns_message(txn, QR | RD | RA, name, answers=[(300, "192.0.2.1")])
        r = struct.pack("!H", len(r)) + r
        if together:
            replies.append(r)
        else:
            fl.s2c(sseq, cseq, PSH | ACK, payload=r)
            sseq += len(r)
    if replies:
        fl.s2c(sseq, cseq, PSH | ACK, payload=b"".join(replies))
    return fl


def _dns_cols(res, ip=CLIENT):
    r = [ln for ln in rows(res) if ln.split()[0] == ip]
    assert len(r) == 1, res.stdout + res.stderr
    return r[0].split()


def test_same_id_question_on_two_client_ports_are_two_transactions(tmp_path):
    a = DnsBuilder(CLIENT, RESOLVER, cport=40000)
    b = DnsBuilder(CLIENT, RESOLVER, cport=40001)
    for txn in range(1, 6):
        a.query(txn, f"h{txn}.example")
        b.t = a.t
        b.query(txn, f"h{txn}.example")
        a.t = b.t
        a.response(txn, f"h{txn}.example", answers=[(300, "192.0.2.1")])
        b.t = a.t
        b.response(txn, f"h{txn}.example", answers=[(300, "192.0.2.1")])
        a.t = b.t
    cols = _dns_cols(dns_cli(tmp_path, write_pcap(tmp_path / "two.pcap", a, b)))
    assert cols[2] == "10" and cols[-1] == "GOOD", cols


def test_tcp_answers_do_not_answer_udp_queries(tmp_path):
    udp = DnsBuilder(CLIENT, RESOLVER, cport=40000)
    for txn in range(1, 6):
        udp.query(txn, f"h{txn}.example")
    tcp = _tcp_exchange([(t, f"h{t}.example") for t in range(1, 6)], t0=0.5)
    v = _dns_row(dns_cli(tmp_path, write_pcap(tmp_path / "ut.pcap", udp, tcp)))
    assert "NO-RESPONSE(5)" in v, v


def test_replies_in_one_tcp_segment_all_count(tmp_path):
    tcp = _tcp_exchange([(t, f"h{t}.example") for t in range(1, 6)], together=True)
    cols = _dns_cols(dns_cli(tmp_path, write_pcap(tmp_path / "seg.pcap", tcp)))
    assert cols[2] == "5" and cols[-1] == "GOOD", cols


def test_tunnelled_dns_queries_are_not_dropped(tmp_path):
    plain = DnsBuilder(CLIENT, RESOLVER, cport=40000)
    for txn in range(1, 6):
        plain.query(txn, f"h{txn}.example")
        plain.response(txn, f"h{txn}.example", answers=[(300, "192.0.2.1")])
    tun = DnsBuilder(CLIENT, RESOLVER, cport=40001)
    tun.t = plain.t
    for txn in range(11, 16):
        tun.query(txn, f"t{txn}.example")
    v = _dns_row(dns_cli(tmp_path, write_pcap(tmp_path / "tun.pcap", plain, _tunnel(tun))))
    assert "NO-RESPONSE(5)" in v, v
