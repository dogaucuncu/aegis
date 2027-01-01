# Aegis SOC server. The build context must be the repo root:
#   docker build -f server/Dockerfile -t aegis-soc .
FROM python:3.13-slim
WORKDIR /app

COPY server/requirements.txt ./requirements.txt
COPY crypto /crypto
RUN pip install --no-cache-dir -r requirements.txt && pip install --no-cache-dir -e /crypto

COPY server /app
# Not root, so that a hole in the server does not give away the whole container. docker-compose.yml
# mounts the key folder and can start the server as another user (AEGIS_UID), who has no account here.
RUN useradd --uid 1000 --no-create-home aegis && mkdir -p data keys && chown aegis:aegis data
USER aegis
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
