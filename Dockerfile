FROM python:3.13-slim AS builder

WORKDIR /build
COPY . .
RUN python -m pip wheel --no-deps --wheel-dir /wheels .

FROM python:3.13-slim AS runtime

LABEL org.opencontainers.image.title="VulnScan Pro" \
      org.opencontainers.image.description="Defensive application security assessment toolkit" \
      org.opencontainers.image.source="https://github.com/brahimkedjar/app_vulnirabilities" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WEB_HOST=0.0.0.0 \
    WEB_PORT=8765 \
    REPORTS_DIR=/reports \
    LOG_FILE=/tmp/vulnscan.log

RUN groupadd --system --gid 10001 vulnscan \
    && useradd --system --uid 10001 --gid vulnscan --home-dir /home/vulnscan --create-home vulnscan \
    && mkdir -p /reports /scopes \
    && chown -R vulnscan:vulnscan /reports /scopes

COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir /wheels/*.whl "requests>=2.28" \
    && rm -rf /wheels

USER 10001:10001
WORKDIR /home/vulnscan
VOLUME ["/reports", "/scopes"]
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/health', timeout=3)"

CMD ["vulnscan-web", "--host", "0.0.0.0", "--port", "8765", "--no-browser"]
