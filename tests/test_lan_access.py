"""Phase 18: dashboard over HTTPS on the local network (serve_lan.py)."""

import os

from tests.conftest import PASSWORD


def _new_device_page(client, secure):
    base = "https://192.168.1.9:8443" if secure else "http://localhost"
    assert client.post("/api/v1/auth/login", json={"email": "alice@test.local", "password": PASSWORD},
                       base_url=base).status_code == 200
    return client.post("/devices", data={"name": "PC kantor", "device_type": "windows"},
                       base_url=base).get_data(as_text=True)


def test_pairing_page_shows_ca_bundle_on_local_https(app, client, alice):
    app.config["LOCAL_CA_FILE"] = "rdf-lan-ca.crt"
    page = _new_device_page(client, secure=True)
    assert "--server https://192.168.1.9:8443 --code" in page
    assert "--ca-bundle rdf-lan-ca.crt" in page and "instance\\tls" in page


def test_pairing_page_without_local_ca(app, client, alice):
    app.config["LOCAL_CA_FILE"] = ""
    page = _new_device_page(client, secure=True)
    assert "--ca-bundle" not in page
    app.config["LOCAL_CA_FILE"] = "rdf-lan-ca.crt"
    c2 = app.test_client()
    c2.post("/api/v1/auth/login", json={"email": "alice@test.local", "password": PASSWORD})
    page = c2.post("/devices", data={"name": "PC rumah", "device_type": "windows"}).get_data(as_text=True)
    assert "--code" in page and "--ca-bundle" not in page          # plain http://localhost


def test_pair_rejects_missing_ca_file(tmp_path, capsys):
    from agent.__main__ import main
    rc = main(["--data-dir", str(tmp_path / "d"), "pair", "--server", "https://192.168.1.9:8443",
               "--code", "AAAA-BBBB-CCCC", "--ca-bundle", str(tmp_path / "missing.crt")])
    assert rc == 2 and "CA file not found" in capsys.readouterr().out


def test_pair_stores_absolute_ca_path(tmp_path, monkeypatch):
    import agent.__main__ as cli
    seen = {}
    monkeypatch.setattr(cli, "pair", lambda d, server, code, ver, verify_tls=True: seen.setdefault(
        "verify", verify_tls) and type("C", (), {"device_name": "x", "device_id": "y"})())
    (tmp_path / "rdf-lan-ca.crt").write_text("x")
    monkeypatch.chdir(tmp_path)
    assert cli.main(["--data-dir", "d", "pair", "--server", "https://h:8443", "--code", "c",
                     "--ca-bundle", "rdf-lan-ca.crt"]) == 0
    assert os.path.isabs(seen["verify"]) and seen["verify"].endswith("rdf-lan-ca.crt")


def test_serve_lan_refuses_without_certificate(tmp_path, monkeypatch, capsys):
    import serve_lan
    monkeypatch.setattr(serve_lan, "TLS_DIR", str(tmp_path))
    assert serve_lan.main() == 2
    assert "lan_cert.ps1" in capsys.readouterr().out


def test_pair_errors_are_plain_messages_not_tracebacks(tmp_path, capsys):
    from agent.__main__ import main
    rc = main(["--data-dir", str(tmp_path / "d"), "pair", "--server", "\x16", "--code", "AAAA-BBBB-CCCC"])
    out = capsys.readouterr().out
    assert rc == 2 and "Pairing gagal" in out and "https://P-BALAP:8443" in out   # Ctrl+V typed as ^V
    rc = main(["--data-dir", str(tmp_path / "d"), "pair", "--server", "FHMV-9EVC-CXAD", "--code", "X"])
    assert rc == 2 and "tidak valid" in capsys.readouterr().out                   # code typed as address


def test_agent_sources_have_no_invalid_escapes():
    import glob
    import warnings
    for f in glob.glob("agent/*.py") + glob.glob("shared/*.py") + glob.glob("simulator/*.py"):
        with open(f, encoding="utf-8") as fh:
            src = fh.read()
        with warnings.catch_warnings():
            warnings.simplefilter("error")   # Python 3.12+ shows these as SyntaxWarning to users
            compile(src, f, "exec")
