# ---- Build & test -----------------------------------------------------------
FROM golang:1.26-alpine AS builder

# CGO is required by the SQLite driver (local/standalone mode)
RUN apk add --no-cache build-base

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN go vet ./... \
 && go test -count=1 ./... \
 && CGO_ENABLED=1 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/sentinel-go .

# ---- Runtime ----------------------------------------------------------------
FROM alpine:3.24
RUN apk add --no-cache ca-certificates tzdata \
 && adduser -D -u 10001 sentinel
WORKDIR /home/sentinel
COPY --from=builder /out/sentinel-go /usr/local/bin/sentinel-go
# Numeric, so Kubernetes can verify runAsNonRoot (a name cannot be checked)
USER 10001

EXPOSE 8081
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:${PORT:-8081}/health >/dev/null || exit 1

CMD ["sentinel-go"]
