FROM --platform=linux/amd64 goharbor/harbor-portal:v2.15.5@sha256:2c05137a69a8f1cd51ce238b81f70d774396ff3a92494351857ced142d03253d AS portal

# Run the transformation on the build host even for a foreign target.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS assets
COPY --from=portal /usr/share/nginx/html/index.html /build/index.html
RUN set -eu; html=/build/index.html; \
    grep -q '</head>' "$html"; \
    sed -i 's|</head>|<link rel="stylesheet" href="/cp/panel.css"><script type="module" src="/cp/panel.js"></script></head>|' "$html"; \
    grep -q 'cp/panel.js' "$html"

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

# Preserve Alpine's package inventory. Use the official Portal only for its
# static files, including Swagger UI. The Helm chart mounts its own nginx.conf.
FROM nginx:stable-alpine-slim@sha256:2192246648c6f5e77d39051cc572201eca0eb006a4bad0347eeab4768415b682
# Require the patched BusyBox family and zlib from the base image's signed repositories.
RUN apk add --no-cache --upgrade 'busybox>=1.37.0-r35' 'busybox-binsh>=1.37.0-r35' 'ssl_client>=1.37.0-r35' 'zlib>=1.4-r0'
COPY --from=portal /usr/share/nginx/html/ /usr/share/nginx/html/
COPY --from=assets /build/index.html /usr/share/nginx/html/index.html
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
