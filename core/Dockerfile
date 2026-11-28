FROM python:3.12-slim

# SYNDRAKON core — orchestration layer + console API.
# The five engines run from their own stacks on the same network (see
# docs/INTEGRATION.md); this image contains only syndrakon-core.

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . /app/core
RUN pip install -e /app/core

# dashboard/ brand/ config/ vendor/ are bind-mounted at runtime (compose)
EXPOSE 8900
CMD ["uvicorn", "syndrakon.api:app", "--host", "0.0.0.0", "--port", "8900"]
