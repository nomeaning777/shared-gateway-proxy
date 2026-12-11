FROM --platform=$BUILDPLATFORM golang:1.27.5 AS builder

WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-w -s" -o /out/shared-gateway-proxy ./cmd/shared-gateway-proxy

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/shared-gateway-proxy /shared-gateway-proxy

ENTRYPOINT ["/shared-gateway-proxy"]
