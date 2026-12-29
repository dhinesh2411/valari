# Valari egress proxy image. Build from repo root:
#   docker build -f deploy/sandbox/proxy.Dockerfile -t valari-egress-proxy:latest .
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/valari-proxy ./cmd/valari-proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/valari-proxy /usr/local/bin/valari-proxy
EXPOSE 3128
ENTRYPOINT ["/usr/local/bin/valari-proxy"]
