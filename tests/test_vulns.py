from netrecon.vulns import check_banner


def test_detects_vsftpd_backdoor():
    findings = check_banner(21, "220 (vsFTPd 2.3.4)")
    titles = [f.title for f in findings]
    assert any("backdoor" in t.lower() for t in titles)
    assert any(f.severity == "critical" for f in findings)


def test_flags_telnet_regardless_of_banner():
    findings = check_banner(23, "some random telnet banner")
    assert any("telnet" in f.title.lower() for f in findings)


def test_flags_outdated_openssh():
    findings = check_banner(22, "SSH-2.0-OpenSSH_6.6.1")
    assert any("openssh" in f.title.lower() for f in findings)


def test_does_not_flag_recent_openssh():
    findings = check_banner(22, "SSH-2.0-OpenSSH_9.6")
    assert not any("outdated" in f.title.lower() for f in findings)


def test_http_server_header_disclosure():
    findings = check_banner(80, "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\n")
    assert any("discloses version" in f.title.lower() for f in findings)


def test_no_banner_returns_no_findings():
    assert check_banner(80, None) == []


def test_unrelated_banner_yields_no_false_positive_backdoor():
    findings = check_banner(21, "220 Pure-FTPd ready")
    titles = [f.title.lower() for f in findings]
    assert not any("backdoor" in t for t in titles)
