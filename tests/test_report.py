import json

from netrecon.report import export_json, print_table
from netrecon.scanner import PortResult
from netrecon.vulns import Finding


def test_print_table_handles_no_results(capsys):
    print_table([])
    out = capsys.readouterr().out
    assert "No open ports" in out


def test_print_table_shows_findings(capsys):
    result = PortResult(
        port=21, open=True, service="ftp", banner="220 (vsFTPd 2.3.4)",
        findings=[Finding(port=21, severity="critical", title="vsftpd backdoor", detail="d", reference="CVE-x")],
    )
    print_table([result])
    out = capsys.readouterr().out
    assert "CRITICAL" in out
    assert "vsftpd backdoor" in out


def test_export_json(tmp_path):
    result = PortResult(port=80, open=True, service="http", banner="Apache")
    path = tmp_path / "out.json"
    export_json([result], str(path))
    data = json.loads(path.read_text())
    assert data[0]["port"] == 80
    assert data[0]["service"] == "http"
