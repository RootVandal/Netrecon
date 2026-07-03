from netrecon.scanner import parse_port_spec, scan_ports
import socket
import threading


def test_parse_port_spec_ranges_and_singles():
    assert parse_port_spec("22,80,1000-1003") == [22, 80, 1000, 1001, 1002, 1003]


def test_parse_port_spec_dedupes_and_sorts():
    assert parse_port_spec("80,22,80,22-24") == [22, 23, 24, 80]


def test_parse_port_spec_rejects_out_of_range():
    import pytest
    with pytest.raises(ValueError):
        parse_port_spec("0")
    with pytest.raises(ValueError):
        parse_port_spec("70000")


def _start_dummy_server():
    """Spin up a real listening socket on localhost so we can test against
    an actual open port instead of mocking socket internals."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def accept_loop():
        try:
            while True:
                conn, _ = server.accept()
                conn.close()
        except OSError:
            pass

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    return server, port


def test_scan_ports_finds_open_port_and_skips_closed():
    server, open_port = _start_dummy_server()
    try:
        # pick a port that's essentially guaranteed closed
        closed_port = 1  # requires root to bind, safe bet it's closed here
        results = scan_ports("127.0.0.1", [open_port, closed_port], timeout=0.5)
        found_ports = {r.port for r in results}
        assert open_port in found_ports
        assert closed_port not in found_ports
    finally:
        server.close()
