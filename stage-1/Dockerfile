FROM python:3.12-slim

WORKDIR /app
COPY server.py /app/server.py
RUN mkdir -p /data
VOLUME ["/data"]
EXPOSE 8080
ENV DB_PATH=/data/exposure.sqlite3
CMD ["python3", "-u", "/app/server.py"]
