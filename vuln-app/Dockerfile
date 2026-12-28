FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends iputils-ping curl dnsutils \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir flask==3.0.3
# a small secret an attacker can try to exfiltrate out-of-band
RUN echo "LAB-SECRET-7f3a9c21-EXFIL-ME" > /etc/lab_secret
WORKDIR /app
COPY app.py .
EXPOSE 8080
CMD ["python", "-u", "app.py"]
