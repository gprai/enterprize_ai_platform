FROM cgr.dev/vayunetrix.com/python:3.13.18-dev@sha256:3f6c567f77b16c1111d0b9d18ce9408528054a31c25e5edd8340e9195bc75ad3 AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

USER 0
WORKDIR /build

COPY requirements-runtime.lock ./requirements-runtime.lock
RUN python -m venv /venv \
    && /venv/bin/python -m pip install --require-hashes --no-deps -r requirements-runtime.lock \
    && rm -f requirements-runtime.lock

COPY src/enterprise_ai_platform /application/enterprise_ai_platform
RUN mkdir -p /application/state

FROM cgr.dev/vayunetrix.com/python:3.13.18@sha256:77e3f08e0e97594e3605aff6aec1dd249fcbfce9552e1aaac7f768e79937e39d

ENV PATH=/venv/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ENTERPRISE_AI_AGENT_STORE_PATH=/var/lib/enterprise-ai-platform/w4-002/agent-control-v1.sqlite3

WORKDIR /app

COPY --from=builder --chown=65532:65532 /venv /venv
COPY --from=builder --chown=65532:65532 /application/enterprise_ai_platform ./enterprise_ai_platform
COPY --from=builder --chown=65532:65532 /application/state /var/lib/enterprise-ai-platform/w4-002

USER 65532:65532
EXPOSE 8000
ENTRYPOINT ["/venv/bin/python", "-m", "uvicorn"]
CMD ["enterprise_ai_platform.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
