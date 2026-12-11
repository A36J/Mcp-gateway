FROM node:22-alpine AS build
WORKDIR /ui
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# Dev console: adds the /dev-idp proxy to the mock IdP (docker compose uses this target).
FROM nginx:1.27-alpine AS console-dev
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY nginx.dev.conf /etc/nginx/dev.d/dev-idp.conf
COPY --from=build /ui/dist /usr/share/nginx/html
EXPOSE 8080

# Production console (the default, last stage): no dev routes.
FROM nginx:1.27-alpine AS console
COPY nginx.conf /etc/nginx/conf.d/default.conf
RUN mkdir -p /etc/nginx/dev.d
COPY --from=build /ui/dist /usr/share/nginx/html
EXPOSE 8080
