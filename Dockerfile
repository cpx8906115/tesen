# Tesen: standalone lightweight Docker manager.
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go index.html ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/tesen .
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
COPY --from=build /out/tesen /usr/local/bin/tesen
EXPOSE 8420
ENTRYPOINT ["/usr/local/bin/tesen"]
