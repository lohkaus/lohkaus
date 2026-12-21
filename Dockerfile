# Lohkaus container image.
# Includes drivers for SQLite (default), PostgreSQL and Microsoft SQL Server (ODBC Driver 18),
# both AI providers (Anthropic, OpenAI-compatible) and OIDC auth.
FROM python:3.12-slim-bookworm

ARG ACCEPT_EULA=Y
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Microsoft ODBC Driver 18 for SQL Server (required by mssql+pyodbc)
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl gnupg ca-certificates unixodbc \
 && curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor -o /usr/share/keyrings/microsoft-prod.gpg \
 && echo "deb [arch=amd64,arm64 signed-by=/usr/share/keyrings/microsoft-prod.gpg] https://packages.microsoft.com/debian/12/prod bookworm main" > /etc/apt/sources.list.d/mssql-release.list \
 && apt-get update \
 && ACCEPT_EULA=${ACCEPT_EULA} apt-get install -y --no-install-recommends msodbcsql18 \
 && apt-get purge -y gnupg && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY lohkaus ./lohkaus
RUN pip install ".[ai-all,postgres,mssql,auth]"

# Standalone syslog exporter (stdlib only), handy for `docker run ... python -m syslog_exporter`
COPY exporters ./exporters

# Runs as a non-root user and needs no Linux capabilities (port 8000 is unprivileged), so
# `--cap-drop ALL --security-opt no-new-privileges` works. USER is numeric so Kubernetes
# runAsNonRoot can verify it. /data is group 0 writable so an arbitrary UID with GID 0
# (OpenShift, `--user 12345:0`) can still write the SQLite database there.
RUN useradd --system --uid 10001 --gid 0 --home-dir /data --no-create-home --shell /usr/sbin/nologin lohkaus \
 && mkdir -p /data && chown 10001:0 /data && chmod 0770 /data
USER 10001:0
ENV HOME=/data
WORKDIR /data

ENV LOHKAUS_DATABASE_URL=sqlite:////data/lohkaus.db
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4).status == 200 else 1)"

CMD ["uvicorn", "--factory", "lohkaus.main:create_app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
