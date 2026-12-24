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
COPY runtime/*.go runtime/
RUN go test runtime/*.go && \
    mkdir -p rootfs/etc rootfs/tmp rootfs/home/harbor rootfs/var/log/jobs && \
    chmod 1777 rootfs/tmp && chown 10000:10000 rootfs/home/harbor rootfs/var/log/jobs && \
    printf 'harbor:x:10000:10000:Harbor:/home/harbor:/sbin/nologin\n' >rootfs/etc/passwd && \
    printf 'harbor:x:10000:\n' >rootfs/etc/group
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    ./build.sh "$TARGETARCH" && \
    GOOS=linux GOARCH="$TARGETARCH" go build -trimpath -ldflags="-s -w" -o launch runtime/launch.go

# Copy only runtime data from the matching upstream release.
FROM --platform=linux/amd64 goharbor/harbor-jobservice:v2.15.5@sha256:aafa49237fef5ce8be2990caf7dcd4c9ff8d921d77c129bd36e4a5c510868a7c AS job-files
FROM --platform=linux/amd64 goharbor/harbor-core:v2.15.5@sha256:f7c0ad9b8bae40d4a6460e80be88b6c7d624eebdfbb5690b5b7ae13b4c1bd862 AS core-files
FROM scratch AS server
COPY --from=builder /build/rootfs/ /
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /build/harbor/LICENSE /harbor/LICENSE
COPY --from=builder --chmod=0755 /build/launch /harbor/launch
ENV HOME=/home/harbor
WORKDIR /harbor/
USER 10000:10000

FROM server AS jobservice
COPY --from=job-files /usr/share/zoneinfo/ /usr/share/zoneinfo/
COPY --from=builder --chmod=0755 /build/harbor_jobservice /harbor/harbor_jobservice
VOLUME ["/var/log/jobs/"]
HEALTHCHECK CMD ["/harbor/launch", "jobservice", "health"]
ENTRYPOINT ["/harbor/launch", "jobservice"]
LABEL org.opencontainers.image.title="Coderpunch Harbor Jobservice" \
      org.opencontainers.image.source="https://github.com/coderpunch/harbor-extensions"

FROM server AS core
COPY --from=core-files /usr/share/zoneinfo/ /usr/share/zoneinfo/
COPY --from=core-files /harbor/views/ /harbor/views/
COPY --from=core-files /harbor/icons/ /harbor/icons/
COPY --from=core-files /harbor/migrations/ /harbor/migrations/
COPY --from=core-files /harbor/versions /harbor/versions
COPY --from=builder --chmod=0755 /build/harbor_core /harbor/harbor_core
HEALTHCHECK CMD ["/harbor/launch", "core", "health"]
ENTRYPOINT ["/harbor/launch", "core"]
LABEL org.opencontainers.image.title="Coderpunch Harbor Core" \
      org.opencontainers.image.source="https://github.com/coderpunch/harbor-extensions"
