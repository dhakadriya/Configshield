# ConfigShield (CLI + dashboard). Build the dashboard first: cd frontend && npm ci && npm run build
FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY configshield ./configshield
RUN pip install --no-cache-dir ".[postgres]"
ENV CONFIGSHIELD_HOME=/data
VOLUME ["/data"]
EXPOSE 8080
# The container listens on all interfaces; docker-compose publishes it on 127.0.0.1 only.
CMD ["configshield", "dashboard", "--host", "0.0.0.0", "--port", "8080", "--no-open"]
