FROM python:3.11-slim

WORKDIR /app
COPY . /app

ENV ACTIONFUSE_HOST=0.0.0.0
ENV ACTIONFUSE_PORT=8787
ENV ACTIONFUSE_DB=/data/actionfuse.db

VOLUME ["/data"]
EXPOSE 8787

CMD ["python3", "server.py"]
