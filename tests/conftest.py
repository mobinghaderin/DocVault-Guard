import pytest

from docvault_guard.pii import PIIRedactor


@pytest.fixture(scope="session")
def redactor() -> PIIRedactor:
    return PIIRedactor()
