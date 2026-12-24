FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS builder
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /build
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/go-swagger/go-swagger/cmd/swagger@v0.33.1
COPY Dockerfile scripts/prepare.sh ./
COPY patches/ patches/
RUN ./prepare.sh
COPY overlay/ harbor/src/
COPY scripts/build.sh ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    ./build.sh test
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    ./build.sh "$TARGETARCH"

FROM goharbor/harbor-core:v2.16.0@sha256:0cf4b2269955cb88b0617518573426383705cc9ed54af2801a0a26afc95a3a71
COPY --from=builder --chown=10000:10000 --chmod=0755 /build/harbor_core /harbor/harbor_core
LABEL org.opencontainers.image.title="Harbor Core with workload identity" \
      org.opencontainers.image.source="https://github.com/coderpunch/harbor-workload-identity"
