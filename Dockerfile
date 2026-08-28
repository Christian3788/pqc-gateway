# Stage 1: Build
FROM golang:alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o pqc-gateway main.go

# Stage 2: Minimal Runtime
FROM alpine:3.20

WORKDIR /app
COPY --from=builder /app/pqc-gateway .
COPY cert.pem key.pem ./

EXPOSE 8443
ENTRYPOINT ["./pqc-gateway"]