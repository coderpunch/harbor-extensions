FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS builder
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY *.go ./
COPY config.example.json ./
RUN --network=none go test -mod=readonly ./...
ARG TARGETARCH
RUN GOOS=linux GOARCH=$TARGETARCH go build -mod=readonly -trimpath -o /events .

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /events /events
USER 65532:65532
ENTRYPOINT ["/events"]
