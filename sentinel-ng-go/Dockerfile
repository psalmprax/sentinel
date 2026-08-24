FROM golang:1.24-alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o sentinel-go .

FROM alpine:3.21
RUN addgroup -S app && adduser -S -G app app
WORKDIR /app
COPY --from=builder /app/sentinel-go .
RUN chown -R app:app /app
USER app
# .env is optional - environment variables can be passed at runtime
# If no .env exists, defaults from main.go will be used

EXPOSE 8081
CMD ["./sentinel-go"]
