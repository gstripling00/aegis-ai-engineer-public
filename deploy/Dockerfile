# Aegis worker image (Chapter 12). Build from the repository root:
#   docker build -f deploy/Dockerfile -t aegis:2026.11.4 .
FROM python:3.12-slim
RUN useradd --create-home --uid 10001 aegis
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[part2,part3,part4]"
COPY config ./config
COPY data ./data
COPY policies ./policies
COPY deploy/worker.py ./worker.py
USER aegis
ENV AEGIS_CONFIG_URL=file:///app/config AEGIS_EVIDENCE_URL=file:///app/data LANGGRAPH_STRICT_MSGPACK=true
EXPOSE 9464
CMD ["python", "worker.py"]
