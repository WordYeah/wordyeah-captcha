# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder
ARG VERSION=v0.9.3
WORKDIR /src

COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/ ./web/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/wordyeah-captcha ./cmd/wordyeah-captcha

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/wordyeah-captcha /wordyeah-captcha

ENV WORDYEAH_BIND=0.0.0.0:8080
EXPOSE 8080

USER 65532:65532

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/wordyeah-captcha", "-healthcheck"]

ENTRYPOINT ["/wordyeah-captcha"]
