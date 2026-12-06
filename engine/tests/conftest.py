import pytest

from aduana.config import Settings
from aduana.core import Aduana


@pytest.fixture
def aduana(tmp_path, monkeypatch):
    monkeypatch.setenv("ADUANA_OFFLINE", "1")
    return Aduana(Settings(data_dir=tmp_path))
