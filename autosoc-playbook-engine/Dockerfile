# Use Python 3.11 slim as base image
FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Set environment variables for Python
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Install minimal system dependencies for Python package builds
# Some packages may need build tools for C extensions
RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential && \
    rm -rf /var/lib/apt/lists/*

# Copy dependency configuration and source code needed for installation
COPY pyproject.toml .
COPY src/ ./src/

# Install Python dependencies and the package
# This installs all dependencies from pyproject.toml and makes autosoc module available
RUN pip install --no-cache-dir --upgrade pip setuptools wheel && \
    pip install --no-cache-dir .

# Copy remaining project files (examples, etc.) for runtime
COPY examples/ ./examples/

# Expose port 8000
EXPOSE 8000

# Start uvicorn server
CMD ["uvicorn", "autosoc.main:app", "--host", "0.0.0.0", "--port", "8000"]

