FROM golang:1.23-alpine AS builder
ARG SERVICE=api
WORKDIR /app

COPY . .
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /app/service ./cmd/${SERVICE}

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /app/service /app/service
USER nobody:nobody
ENTRYPOINT ["/app/service"]
