# 1. Start from an official, lightweight Python 3.11 Linux image (smaller & more secure)
FROM python:3.11-slim

# 2. Keep Python logs unbuffered (instant logs in Docker) and avoid writing .pyc files
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# 3. Set the working folder inside the container
WORKDIR /app

# 4. Copy dependency definition first (Docker caches this layer so rebuilds are fast!)
COPY pyproject.toml README.md ./
COPY src ./src

# 5. Install ZeroLeak production dependencies only (no dev/test bloat in production image!)
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir .

# 6. Document the port FastAPI listens on inside the container
EXPOSE 8000

# 7. Start the FastAPI server with uvicorn listening on all network interfaces (0.0.0.0)
CMD ["uvicorn", "zeroleak.api:app", "--host", "0.0.0.0", "--port", "8000"]
