FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    APP_REQUIRE_SUPABASE=1

WORKDIR /app

COPY requirements.txt ./
RUN python -m pip install -r requirements.txt \
    && useradd --system --uid 10001 --no-create-home app

COPY *.py ./
COPY public ./public

USER app
CMD ["sh", "-c", "exec python server.py --host 0.0.0.0 --port \"${PORT:-8080}\""]
