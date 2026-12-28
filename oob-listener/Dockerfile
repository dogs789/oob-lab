FROM python:3.12-slim
RUN pip install --no-cache-dir dnslib==0.9.25
WORKDIR /app
COPY listener.py .
EXPOSE 53/udp 80/tcp 8081/tcp
CMD ["python", "-u", "listener.py"]
