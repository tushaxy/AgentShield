FROM python:3.12-slim

WORKDIR /app

RUN groupadd -r agentshield && useradd -r -g agentshield agentshield

COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY backend /app/backend
COPY benchmarks /app/benchmarks

RUN mkdir -p /app/sandbox_workspace && chown -R agentshield:agentshield /app

USER agentshield
WORKDIR /app/backend

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
