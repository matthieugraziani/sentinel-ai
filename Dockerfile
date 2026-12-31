FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# Optional Claude integration: docker build --build-arg INSTALL_AI=true -t sentinelai .
ARG INSTALL_AI=false
RUN if [ "$INSTALL_AI" = "true" ]; then \
        pip install --no-cache-dir "anthropic>=0.25.0"; \
    fi

COPY ai ./ai
COPY cli ./cli
COPY scanner ./scanner

RUN useradd --uid 10001 --create-home appuser \
    && mkdir -p /reports \
    && chown appuser:appuser /reports

USER appuser

ENTRYPOINT ["python", "cli/run.py"]
