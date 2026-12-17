# SAURON en contenedor: servicio colector + motor 24/7 + consola, para un servidor Linux siempre encendido.
FROM python:3.13-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nodejs openssh-client ca-certificates tzdata tini \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir ldap3 pywinrm pypsrp pyyaml cryptography
ENV TZ=America/Santiago HOME=/data PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY . /app
RUN python herramientas/construir.py \
 && useradd -u 10001 -M -d /data -s /usr/sbin/nologin sauron
USER sauron
EXPOSE 8765
HEALTHCHECK --interval=60s --timeout=10s --start-period=120s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/estado', timeout=8)"
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python", "herramientas/sauron_servicio.py", "--config", "/data/.sauron/config.json"]
