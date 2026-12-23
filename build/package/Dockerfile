# The tuning service, which suggests decisions for the learning.
#
#   docker build -f build/package/Dockerfile -t openappsec-smartsync-tuning .
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY dependencies ./dependencies
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/app ./cmd/server/

FROM alpine:3.24
RUN apk upgrade --no-cache && apk add --no-cache libcap-setcap && adduser -D -g '' appuser
COPY --from=build /out/app /go/bin/app
# port 80 without root
RUN setcap cap_net_bind_service=+ep /go/bin/app && apk del --no-cache libcap-setcap
COPY configs/ /configs/
COPY LICENSE /licenses/
LABEL org.opencontainers.image.source=https://github.com/benerages/openappsec-smartsync-tuning \
      org.opencontainers.image.licenses=Apache-2.0
USER appuser
EXPOSE 80
ENTRYPOINT ["/go/bin/app"]
