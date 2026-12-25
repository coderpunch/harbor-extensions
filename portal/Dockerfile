FROM --platform=$BUILDPLATFORM goharbor/harbor-portal:v2.16.0@sha256:58f6b3f0e2a1ba17c1305e76a817421647fba10671030b8b5aa1cf7819d5eecd AS portal

# Rebuild both apps from the same immutable source as Core. The official
# image supplies only the published API schema, never executable JS.
FROM --platform=$BUILDPLATFORM node:24-bookworm@sha256:94e2ee3f505eff24c7ce2b866a6df9285f9652c42c9beefd1070ec3effc13e1f AS assets
WORKDIR /build
COPY scripts/prepare.sh portal/build/ ./
COPY --from=portal /usr/share/nginx/html/swagger.json /build/swagger.json
RUN --mount=type=cache,target=/root/.npm bash compile.sh

COPY <<'NGINX' /build/nginx.conf
worker_processes auto;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events { worker_connections 1024; }
http {
    access_log /dev/stdout;
    client_body_temp_path /tmp/client_body_temp;
    proxy_temp_path /tmp/proxy_temp;
    fastcgi_temp_path /tmp/fastcgi_temp;
    uwsgi_temp_path /tmp/uwsgi_temp;
    scgi_temp_path /tmp/scgi_temp;
    server_tokens off;
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    server {
        listen 8080;
        root /usr/share/nginx/html;
        index index.html;
        location /devcenter-api-2.0 { try_files $uri $uri/ /swagger-ui-index.html; }
        location / { try_files $uri $uri/ /index.html; }
        location = /index.html { add_header Cache-Control "no-store, no-cache, must-revalidate"; }
    }
}
NGINX

# Keep build evidence outside the document root. Helm mounts its own nginx.conf.
FROM nginx:stable-alpine-slim@sha256:2192246648c6f5e77d39051cc572201eca0eb006a4bad0347eeab4768415b682
# Require the patched BusyBox family and zlib from the base image's signed repositories.
RUN apk add --no-cache --upgrade 'busybox>=1.37.0-r35' 'busybox-binsh>=1.37.0-r35' 'ssl_client>=1.37.0-r35' 'zlib>=1.4-r0'
RUN rm -rf /usr/share/nginx/html
COPY --from=assets /build/html/ /usr/share/nginx/html/
COPY --from=assets /build/evidence/ /usr/share/harbor-build/
COPY --from=assets /build/nginx.conf /etc/nginx/nginx.conf
COPY portal/assets/ /usr/share/nginx/html/cp/
USER 10000:10000
ENTRYPOINT []
CMD ["nginx", "-g", "daemon off;"]
EXPOSE 8080 8443
STOPSIGNAL SIGQUIT
HEALTHCHECK CMD wget -q --spider -T 3 http://127.0.0.1:8080/ || wget -q --spider --no-check-certificate -T 3 https://127.0.0.1:8443/ || exit 1
LABEL org.opencontainers.image.title="Coderpunch Harbor Portal" \
      org.opencontainers.image.source="https://github.com/coderpunch/harbor-extensions"
