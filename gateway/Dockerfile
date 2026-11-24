FROM nginx:1.29-alpine

RUN apk add --no-cache gettext \
    && mkdir -p /tmp/client_body_temp /tmp/proxy_temp \
    && chown -R nginx:nginx /tmp /var/cache/nginx /var/log/nginx /etc/nginx
COPY gateway/nginx.conf.template /etc/nginx/templates/sentinel.conf.template
COPY gateway/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh

USER nginx
EXPOSE 8080
ENTRYPOINT ["/entrypoint.sh"]
