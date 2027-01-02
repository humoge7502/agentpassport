FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN pip install --no-cache-dir --upgrade pip
COPY pyproject.toml uv.lock ./
COPY sdk/python ./sdk/python
COPY src ./src
RUN pip install --no-cache-dir -e ./sdk/python -e .
COPY web ./web
COPY examples ./examples
COPY integrations ./integrations
RUN useradd -r -u 10001 appuser && mkdir -p /data && chown -R appuser:appuser /app /data
USER appuser
ENV AGENTPASSPORT_DB=/data/agentpassport.db
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz').status==200 else 1)"
CMD ["uvicorn", "agentpassport.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
