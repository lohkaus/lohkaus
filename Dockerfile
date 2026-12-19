# Netflow Visualizer container image.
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
COPY netflowviz ./netflowviz
RUN pip install ".[ai-all,postgres,mssql,auth]"

# Standalone syslog exporter (stdlib only), handy for `docker run ... python -m syslog_exporter`
COPY exporters ./exporters

RUN useradd --system --uid 10001 --home /data netflowviz && mkdir -p /data && chown netflowviz /data
USER netflowviz
WORKDIR /data

ENV NETFLOWVIZ_DATABASE_URL=sqlite:////data/netflowviz.db
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4).status == 200 else 1)"

CMD ["uvicorn", "--factory", "netflowviz.main:create_app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
