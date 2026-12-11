# Two images from one file:
#   docker build --target dev .   gateway + mocks + dev feed key and catalog (docker compose uses this)
#   docker build .                production gateway (the last stage): no mocks, no dev keys, no dev IdP
FROM python:3.13-slim AS base
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN useradd --system --uid 10001 mcpgw

FROM base AS dev
RUN pip install --no-cache-dir .
COPY fixtures ./fixtures
COPY deploy/dev ./deploy/dev
USER 10001
EXPOSE 8080
CMD ["mcpgw"]

FROM base AS gateway
# The mocks (including the dev IdP) and deploy/dev (the dev feed's private
# key) never enter the production image.
RUN rm -rf src/mcpgw_mocks && pip install --no-cache-dir . && rm -rf src
USER 10001
EXPOSE 8080
CMD ["mcpgw"]
