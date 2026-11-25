import pytest

from tests.sample_factory import build_all


@pytest.fixture(scope="session")
def samples(tmp_path_factory):
    return build_all(tmp_path_factory.mktemp("samples"))