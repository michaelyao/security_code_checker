FROM python:3.12-slim

ARG GOG_VERSION=0.48.1
ARG TARGETARCH=amd64

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && cd /tmp \
 && base=https://github.com/openclaw/gogcli/releases/download/v${GOG_VERSION} \
 && f=gogcli_${GOG_VERSION}_linux_${TARGETARCH}.tar.gz \
 && curl -fsSLO "$base/$f" && curl -fsSLO "$base/checksums.txt" \
 && grep " $f\$" checksums.txt | sha256sum -c - \
 && tar xzf "$f" && install -m 0755 "$(find . -type f -name gog | head -1)" /usr/local/bin/gog \
 && rm -rf /tmp/* && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
COPY static ./static

RUN useradd -m -u 1000 app && mkdir -p /gog /data && chown app:app /gog /data
USER app

# gog stores config + encrypted tokens here (mounted volume)
ENV GOG_HOME=/gog \
    GOG_KEYRING_BACKEND=file \
    DBUS_SESSION_BUS_ADDRESS=disabled: \
    DATA_DIR=/data \
    PYTHONUNBUFFERED=1

EXPOSE 8080
CMD ["gunicorn", "-b", "0.0.0.0:8080", "-w", "2", "--threads", "8", "--timeout", "90", "--preload", "app:app"]
