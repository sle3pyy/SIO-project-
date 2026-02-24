FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_URL=sqlite:////data/secureshare.db

WORKDIR /app

# System deps for cryptography
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Install API dependencies (shared requirements at repo root)
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy only what the API needs
COPY app ./app
COPY deployment/entrypoint.sh /entrypoint.sh
RUN mkdir -p /app/deployment/db-start
COPY deployment/db-start/populate_db.py /app/deployment/db-start/populate_db.py

# Persist SQLite database in a mounted volume
RUN mkdir -p /data

EXPOSE 8000

RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
