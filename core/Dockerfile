FROM python:3.12-slim

# SYNDRAKON core — orchestration layer + console API.
# The five engines run from their own stacks on the same network (see
# docs/INTEGRATION.md); this image contains only syndrakon-core.

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

# Dépendances système de WeasyPrint (export PDF des rapports dans le conteneur).
RUN apt-get update && apt-get install -y --no-install-recommends \
      libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 libcairo2 \
      libharfbuzz0b libffi8 fontconfig fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . /app/core
RUN pip install -e /app/core

# dashboard/ brand/ config/ vendor/ are bind-mounted at runtime (compose)
EXPOSE 8900
CMD ["uvicorn", "syndrakon.api:app", "--host", "0.0.0.0", "--port", "8900"]
