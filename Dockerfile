# Stage 1: static frontend
FROM node:22-alpine AS web-builder
WORKDIR /app/web
COPY web/package*.json ./
RUN npm ci
COPY web/ .
RUN npm run build

# Stage 2: backend with the UI embedded
FROM golang:1.26-alpine AS go-builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-builder /app/web/out ./web/out
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o cyclops ./cmd/cyclops

# Stage 3: runtime (non-root)
FROM alpine:3.20
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 cyclops
WORKDIR /app
COPY --from=go-builder /app/cyclops .
COPY catalog/ ./catalog/
COPY templates/ ./templates/
USER cyclops
EXPOSE 8080
ENTRYPOINT ["./cyclops"]
