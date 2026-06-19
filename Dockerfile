FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

ENV PROXY_HOST=0.0.0.0
ENV PROXY_PORT=8080
EXPOSE 8080

CMD ["sqli-guard-proxy"]

