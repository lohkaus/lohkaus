# Public read-only demo: the released image plus a pre-filled SQLite database.
#   docker build -f deploy/demo/Dockerfile --build-arg BASE_IMAGE=ghcr.io/lohkaus/lohkaus:latest -t lohkaus-demo .
# The data is baked into the image, so every new container (and every new Cloud Run revision) starts
# from the same clean state. .github/workflows/demo.yml rebuilds and redeploys it every night.
ARG BASE_IMAGE=ghcr.io/lohkaus/lohkaus:latest
FROM ${BASE_IMAGE}

COPY --chown=lohkaus deploy/demo/seed.py /app/demo/seed.py
COPY --chown=lohkaus tests/fixtures /app/demo/fixtures

ENV LOHKAUS_DATABASE_URL=sqlite:////data/lohkaus.db
# Optional build secret "anthropic_api_key": adds a recommendation reviewed by Claude. The key is only
# used during this build step; it is not stored in the image.
RUN --mount=type=secret,id=anthropic_api_key,required=false \
    if [ -s /run/secrets/anthropic_api_key ]; then export ANTHROPIC_API_KEY="$(cat /run/secrets/anthropic_api_key)"; fi; \
    python /app/demo/seed.py --fixtures /app/demo/fixtures

ENV LOHKAUS_READ_ONLY=1 \
    LOHKAUS_AI_ENABLED=0 \
    LOHKAUS_EXPOSURE_FETCH=0
