import _common


def test_is_private():
    assert _common.is_private("10.0.0.1")
    assert _common.is_private("192.168.1.1")
    assert _common.is_private("172.16.5.5")
    assert not _common.is_private("8.8.8.8")
    assert not _common.is_private("1.2.3.4")


def test_is_private_malformed_is_public():
    assert not _common.is_private("")
    assert not _common.is_private("not-an-ip")
    assert not _common.is_private("999.999.999.999")


def test_truthy():
    assert _common.truthy("1")
    assert _common.truthy("1,1")
    assert not _common.truthy("")
    assert not _common.truthy("   ")


def test_flag():
    assert _common.flag("True")
    assert not _common.flag("False")
    assert not _common.flag("")


def _truncated_tcp_pcap(tmp_path):
    from pcaps import FlowBuilder, write_pcap
    fb = FlowBuilder().handshake()
    for i in range(20):
        fb.c2s(1 + i * 10, 1, 0x18, payload=b"x" * 10)
    pcap = write_pcap(tmp_path / "full.pcap", fb)
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(pcap.read_bytes()[:-30])      # stop mid-way through the last frame
    return cut


def test_truncated_capture_is_analysed_with_a_warning(tmp_path, capsys):
    rows = _common.tshark_fields(_truncated_tcp_pcap(tmp_path), ["tcp.stream"])
    assert len(rows) == 22
    assert "cut short" in capsys.readouterr().err


def test_truncated_capture_voip(tmp_path):
    import subprocess
    import sys

    from conftest import ROOT
    from pcaps import RtpStream, write_pcap
    out = RtpStream("10.0.0.10", 20000, "93.184.216.34", 30000, 0x1).run(300)
    inn = RtpStream("93.184.216.34", 30000, "10.0.0.10", 20000, 0x2).run(300)
    pcap = write_pcap(tmp_path / "v.pcap", out, inn)
    pcap.write_bytes(pcap.read_bytes()[:-50])
    res = subprocess.run([sys.executable, str(ROOT / "voip-triage.py"), str(pcap),
                          "--min-packets", "50", "--no-audio"],
                         capture_output=True, text=True)
    assert res.returncode == 0 and "cut short" in res.stderr
    assert "1 call(s)" in res.stdout
