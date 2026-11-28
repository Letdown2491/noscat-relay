FROM golang:1.26-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
# The patched khatru (go.mod replaces it with this directory).
COPY third_party ./third_party
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o noscat-relay

FROM alpine:latest

WORKDIR /app

RUN apk add --no-cache ca-certificates

COPY --from=builder /app/noscat-relay .

EXPOSE 3340

CMD ["./noscat-relay"]
