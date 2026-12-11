import pytest

from taintguard import Guard, Origin

API_KEY = "sk-test-51HdemoKEY0000000000abcd"


@pytest.fixture
def guard():
    g = Guard.from_file("config/policy.yaml")
    g.observe("You are a helpful email and research assistant.", Origin.trusted("system"))
    return g


@pytest.fixture(autouse=True)
def _receipts_tmp(tmp_path, monkeypatch):
    monkeypatch.setenv("TAINTGUARD_RECEIPTS", str(tmp_path / "receipts"))
