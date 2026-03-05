FROM golang:1.21-alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o sentinel-go .

FROM alpine:latest
WORKDIR /root/
COPY --from=builder /app/sentinel-go .
# .env is optional - environment variables can be passed at runtime
# If no .env exists, defaults from main.go will be used

EXPOSE 8081
CMD ["./sentinel-go"]
