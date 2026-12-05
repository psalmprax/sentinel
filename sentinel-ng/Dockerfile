# ---- Build ------------------------------------------------------------------
FROM node:26-alpine AS build-stage
WORKDIR /app
COPY package*.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# ---- Serve (non-root nginx on 8080) -----------------------------------------
FROM nginx:1.31-alpine AS production-stage
RUN mkdir -p /tmp/client_body_temp /tmp/proxy_temp \
    && chown -R nginx:nginx /tmp /var/cache/nginx /var/log/nginx /etc/nginx
COPY --from=build-stage /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/nginx.conf
RUN chown -R nginx:nginx /usr/share/nginx/html /etc/nginx/nginx.conf
# nginx is uid 101 in the official Alpine image; numeric so Kubernetes can verify runAsNonRoot
USER 101:101
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/ >/dev/null || exit 1
CMD ["nginx", "-g", "daemon off;"]
