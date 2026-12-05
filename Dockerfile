# Central platform image (API + dashboard). The Windows Agent is NOT part of this image.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 APP_ENV=production
WORKDIR /app

RUN useradd --create-home --uid 10001 rdf
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend ./backend
COPY shared ./shared
COPY migrations ./migrations
COPY wsgi.py ./
COPY deploy ./deploy

# evidence must live on a persistent, private volume (or object storage)
RUN mkdir -p /data/evidence && chown -R rdf:rdf /data
ENV EVIDENCE_STORAGE_DIR=/data/evidence
USER rdf

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('PORT','8000'))"
# run migrations, then the production WSGI server (never the Flask dev server)
CMD ["sh", "-c", "flask --app wsgi db upgrade && gunicorn -c deploy/gunicorn.conf.py wsgi:app"]
