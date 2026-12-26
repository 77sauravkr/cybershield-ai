# syntax=docker/dockerfile:1.7
ARG NODE_IMAGE=node:22-bookworm-slim
FROM ${NODE_IMAGE} AS build
WORKDIR /web
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.31-alpine-slim
# The base image can lag behind Alpine's security fixes. OS_UPGRADE=0 is for builds without access to the Alpine mirror.
ARG OS_UPGRADE=1
USER root
RUN [ "$OS_UPGRADE" = 0 ] || apk upgrade --no-cache
USER 101
COPY nginx.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build /web/dist /usr/share/nginx/html
# API_UPSTREAM is only used where nginx also proxies the API (Docker Compose). On AWS the load balancer splits the paths.
ENV API_UPSTREAM=api:8000 NGINX_ENVSUBST_FILTER=API_UPSTREAM|NGINX_LOCAL_RESOLVERS NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1
EXPOSE 8080
