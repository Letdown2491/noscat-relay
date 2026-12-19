# Reads the database of 0.4 and older, so that its events move over at the
# first start.
FROM golang:1.26-alpine AS exporter

WORKDIR /src

COPY migrate ./

RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o /noscat-relay-export .

FROM rust:1-alpine AS builder

WORKDIR /app

RUN apk add --no-cache musl-dev

COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY static ./static

COPY --from=exporter /noscat-relay-export /
RUN NOSCAT_RELAY_EXPORT=/noscat-relay-export cargo build --release --locked

FROM alpine:latest

WORKDIR /app

COPY --from=builder /app/target/release/noscat-relay .

EXPOSE 3340

CMD ["./noscat-relay"]
