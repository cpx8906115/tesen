# Tesen: standalone lightweight Docker manager.
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go index.html ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/tesen . \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/tesen-linux-amd64 . \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/tesen-linux-arm64 . \
 && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/tesen-darwin-amd64 . \
 && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/tesen-darwin-arm64 .
FROM alpine:3.25
RUN apk add --no-cache ca-certificates tzdata
COPY --from=build /out/tesen /usr/local/bin/tesen
# Agent 二进制托管（目标机免 Docker 一键安装下载）
COPY --from=build /out/tesen-linux-amd64 /out/tesen-linux-arm64 /out/tesen-darwin-amd64 /out/tesen-darwin-arm64 /opt/tesen-bin/
EXPOSE 8420
ENTRYPOINT ["/usr/local/bin/tesen"]
