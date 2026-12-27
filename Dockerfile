# mmxd, the reference server. Configure it with MMX_* environment variables (docs/self-hosting.md);
# keep /data on a volume: it holds the database and the server's signing key.
FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/mmxd ./cmd/mmxd

FROM alpine:3.21
RUN apk add --no-cache ca-certificates \
 && adduser -D -u 10001 mmxd \
 && mkdir /data && chown mmxd /data
COPY --from=build /out/mmxd /usr/local/bin/mmxd
USER mmxd
ENV MMX_DATA=/data
VOLUME /data
EXPOSE 8701
ENTRYPOINT ["mmxd", "serve"]
