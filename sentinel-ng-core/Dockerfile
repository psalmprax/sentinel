FROM python:3.11-slim

# Install system dependencies for PostgreSQL and ML libraries
RUN apt-get update && apt-get install -y \
    gcc \
    libpq-dev \
    python3-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

COPY . .
RUN addgroup --system app && adduser --system --ingroup app app \
    && mkdir -p /app/data /app/models /tmp/sentinel \
    && chown -R app:app /app /tmp/sentinel
USER app
EXPOSE 8000
CMD ["python", "-m", "app.main"]
