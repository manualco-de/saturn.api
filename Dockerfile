FROM python:3.14-slim AS build

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
COPY pyproject.toml README.md ./
COPY app ./app
RUN pip install .

FROM python:3.14-slim

ENV PATH="/opt/venv/bin:$PATH" PYTHONUNBUFFERED=1
RUN useradd --system --uid 10001 --no-create-home saturn
WORKDIR /srv/saturn
COPY --from=build /opt/venv /opt/venv
COPY alembic.ini worker.py ./
COPY alembic ./alembic
USER saturn

EXPOSE 8000
# Only Caddy can reach the API on the internal network, so forwarded headers are trusted.
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
