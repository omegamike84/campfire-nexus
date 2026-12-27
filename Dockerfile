# syntax=docker/dockerfile:1.7
# Multi-arch (linux/amd64, linux/arm64) Campfire Nexus image
# Debian Trixie ships OpenSSL 3.5+ natively with FIPS 204 (ML-DSA-65).

FROM python:3.12-slim-trixie AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FORWARDED_ALLOW_IPS="127.0.0.1"

WORKDIR /app

RUN groupadd --system --gid 10001 nexus \
    && useradd --system --uid 10001 --gid nexus --home-dir /app --shell /usr/sbin/nologin nexus

COPY --chown=root:root pyproject.toml README.md LICENSE alembic.ini ./
COPY --chown=root:root alembic ./alembic
COPY --chown=root:root src ./src

RUN pip install --no-cache-dir "." \
    && chown -R root:root /app \
    && chmod -R u=rwX,go=rX /app

USER nexus

EXPOSE 8080

CMD ["sh", "-c", "if [ \"${NEXUS_AUTO_MIGRATE:-true}\" = \"true\" ]; then alembic upgrade head; fi && exec uvicorn campfire_nexus.app:app --host 0.0.0.0 --port 8080 --workers 1 --timeout-graceful-shutdown 10 --timeout-keep-alive 30 --proxy-headers --forwarded-allow-ips \"${FORWARDED_ALLOW_IPS:-127.0.0.1}\""]
