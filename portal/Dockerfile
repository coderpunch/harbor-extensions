FROM goharbor/harbor-portal:v2.16.0@sha256:58f6b3f0e2a1ba17c1305e76a817421647fba10671030b8b5aa1cf7819d5eecd AS portal

# Run the transformation on the build host even for a foreign target.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS assets
COPY --from=portal /usr/share/nginx/html/index.html /build/index.html
RUN set -eu; html=/build/index.html; \
    grep -q '</head>' "$html"; \
    sed -i 's|</head>|<link rel="stylesheet" href="/cp/panel.css"><script type="module" src="/cp/panel.js"></script></head>|' "$html"; \
    grep -q 'cp/panel.js' "$html"

FROM portal
COPY --from=assets /build/index.html /usr/share/nginx/html/index.html
COPY portal/assets/ /usr/share/nginx/html/cp/
LABEL org.opencontainers.image.title="Coderpunch Harbor Portal" \
      org.opencontainers.image.source="https://github.com/coderpunch/harbor-extensions"
