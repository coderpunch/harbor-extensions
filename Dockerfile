FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS builder
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /build
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/go-swagger/go-swagger/cmd/swagger@v0.33.1
COPY Dockerfile ./
COPY portal/Dockerfile portal/Dockerfile
COPY scripts/prepare.sh scripts/version.sh scripts/
COPY features/ features/
RUN scripts/prepare.sh
COPY overlay/ harbor/src/
COPY scripts/build.sh ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    ./build.sh test
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    ./build.sh "$TARGETARCH"

# Keep the upstream filesystem, permissions, certificates and entrypoints.
# Flatten each patched tree so the original binary is absent from the layers.
FROM goharbor/harbor-jobservice:v2.16.0@sha256:72f2ea2daf9f4279be54775090d2dcb6834e111ac635df8f6a88d13536785f60 AS job-files
COPY --from=builder --chown=10000:10000 --chmod=0755 /build/harbor_jobservice /harbor/harbor_jobservice

FROM scratch AS jobservice
COPY --from=job-files / /
WORKDIR /harbor/
VOLUME ["/var/log/jobs/"]
USER harbor
HEALTHCHECK CMD curl --fail -s http://localhost:8080/api/v1/stats || curl -sk --fail --key /etc/harbor/ssl/job_service.key --cert /etc/harbor/ssl/job_service.crt https://localhost:8443/api/v1/stats || exit 1
ENTRYPOINT ["/harbor/entrypoint.sh"]
LABEL org.opencontainers.image.title="Coderpunch Harbor Jobservice" \
      org.opencontainers.image.source="https://github.com/coderpunch/harbor-extensions"

FROM goharbor/harbor-core:v2.16.0@sha256:0cf4b2269955cb88b0617518573426383705cc9ed54af2801a0a26afc95a3a71 AS core-files
COPY --from=builder --chown=10000:10000 --chmod=0755 /build/harbor_core /harbor/harbor_core

FROM scratch AS core
COPY --from=core-files / /
WORKDIR /harbor/
USER harbor
HEALTHCHECK CMD curl --fail -s http://localhost:8080/api/v2.0/ping || curl -k --fail -s https://localhost:8443/api/v2.0/ping || exit 1
ENTRYPOINT ["/harbor/entrypoint.sh"]
LABEL org.opencontainers.image.title="Coderpunch Harbor Core" \
      org.opencontainers.image.source="https://github.com/coderpunch/harbor-extensions"
