# NACHTKLAUE — backend image
# Build:  docker build -t nachtklaue .
# Run:    docker run --rm -p 127.0.0.1:8080:8080 -v $(pwd)/data:/app/data nachtklaue
FROM python:3.13-slim AS runtime

# Keep it unprivileged by default; the app only needs its data volume.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NKT_HOST=0.0.0.0 \
    NKT_PORT=8080

WORKDIR /app

# Install deps first for layer caching.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY frontend ./frontend

# Persist state (sqlite, logs, reports) on a volume.
VOLUME ["/app/data"]
EXPOSE 8080

# Localhost binding is enforced by the Compose network, not the process,
# so the container listens on 0.0.0.0 but is published on 127.0.0.1 only.
CMD ["python", "-m", "app.run"]
