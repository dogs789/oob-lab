FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl dnsutils iputils-ping \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir requests==2.32.3
WORKDIR /app
COPY verify.py .
# stay up so you can `docker compose exec attacker python verify.py`
CMD ["sleep", "infinity"]
