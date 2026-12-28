FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    KINLO_DATA_DIR=/var/lib/kinlo

WORKDIR /srv/kinlo
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && adduser --disabled-password --gecos "" --uid 10001 kinlo \
    && mkdir -p /var/lib/kinlo \
    && chown -R kinlo:kinlo /srv/kinlo /var/lib/kinlo

COPY --chown=kinlo:kinlo . .
USER 10001:10001
EXPOSE 8000
CMD ["sh", "-c", "python -m waitress --listen=0.0.0.0:${PORT:-8000} app:app"]
