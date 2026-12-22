FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /srv/webguard
COPY requirements.txt .
RUN python -m pip install --no-cache-dir --disable-pip-version-check -r requirements.txt && python -m pip check
COPY app/ app/
COPY data/ data/
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=6s --start-period=15s --retries=3 CMD ["python","-c","import http.client as h; c=h.HTTPConnection('127.0.0.1',8000,timeout=4); c.request('GET','/api/health'); exit(0 if c.getresponse().status==200 else 1)"]
CMD ["python","-m","uvicorn","app.main:app","--host","0.0.0.0","--port","8000","--workers","1","--no-access-log","--no-proxy-headers","--no-server-header"]
