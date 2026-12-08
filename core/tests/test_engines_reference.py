"""Moteurs de référence locaux : provisioning, services REST, disponibilité, run()."""
import time

import pytest

from syndrakon.adapters.base import Capability, Task
from syndrakon.adapters.drake import DrakeEngine
from syndrakon.adapters.oracle import OracleEngine
from syndrakon.adapters.talon import TalonEngine
from syndrakon.engines import provision_local_engines, serve_background


@pytest.fixture
def vendor(tmp_path, monkeypatch):
    monkeypatch.setenv("SYNDRAKON_VENDOR", str(tmp_path))
    return tmp_path


def test_provision_writes_reference_packages(vendor):
    done = provision_local_engines(vendor)
    assert set(done) == {"talon", "oracle"}
    assert (vendor / "talon" / "pyproject.toml").exists()
    assert (vendor / "oracle" / "oracle" / "run.py").exists()


def test_provision_is_idempotent(vendor):
    provision_local_engines(vendor)
    assert provision_local_engines(vendor) == []  # déjà présents


def test_talon_available_and_runs_after_provision(vendor, tmp_path, monkeypatch):
    provision_local_engines(vendor)
    monkeypatch.chdir(tmp_path)
    eng = TalonEngine({})
    assert eng.available() is True
    res = eng.run(Task(Capability.WEBAPP, "10.10.20.30", "assess"))
    assert res.findings and res.findings[0].source == "TALON"


def test_oracle_available_and_runs_after_provision(vendor, tmp_path, monkeypatch):
    provision_local_engines(vendor)
    monkeypatch.chdir(tmp_path)
    eng = OracleEngine({})
    assert eng.available() is True
    res = eng.run(Task(Capability.EXPLOIT, "http://10.10.20.30", "find vulns"))
    assert res.findings and res.findings[0].source == "ORACLE"


def test_rest_reference_services_make_engines_up():
    servers = serve_background()
    try:
        time.sleep(0.3)
        assert DrakeEngine({}).available() is True
        res = DrakeEngine({}).run(Task(Capability.EXPLOIT, "10.0.0.5", "own"))
        assert res.findings and res.findings[0].source == "DRAKE"
    finally:
        for s in servers:
            s.shutdown()


def test_pdf_generation_if_engine_present():
    import pytest

    from syndrakon.report_pdf import html_to_pdf, pdf_available
    if not pdf_available():
        pytest.skip("aucun moteur PDF sur l'hôte")
    pdf = html_to_pdf("<!DOCTYPE html><html><body><h1>SYNDRAKON</h1></body></html>")
    assert pdf and pdf[:5] == b"%PDF-"
