# ── STAGE 1: Build the React Frontend ──────────────────────────────────
FROM node:20-slim AS frontend-builder
WORKDIR /build

# Copy frontend source and build configurations
COPY frontend/package*.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

# ── STAGE 2: Python Application Runner ────────────────────────────────
FROM python:3.11-slim
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libgomp1 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install python requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend codebase
COPY . .

# Copy compiled React build assets from Stage 1 into the python application structure
COPY --from=frontend-builder /build/dist ./frontend/dist

# Train the ML models and download the fallback GeoIP data during build
RUN python ml/train.py && python scripts/download_geoip.py || true

ENV PORT=8000
EXPOSE 8000

CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-8000}"]
