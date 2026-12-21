import pytest
from fastapi import FastAPI

from app.core.email import get_email_sender
from tests.fakes.email import FakeEmailSender


@pytest.fixture
def sender(app: FastAPI) -> FakeEmailSender:
    fake = FakeEmailSender()
    app.dependency_overrides[get_email_sender] = lambda: fake
    return fake
