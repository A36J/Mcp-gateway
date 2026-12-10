# One image for the gateway, the mocks, the dev feed and the CLI.
FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --system --uid 10001 mcpgw
COPY fixtures ./fixtures
COPY deploy/dev ./deploy/dev
USER 10001
EXPOSE 8080
CMD ["mcpgw"]
