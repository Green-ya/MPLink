# MPLink node production image: one static binary + embedded SPA in a
# minimal Alpine runtime. Build context is the repository root (the
# awgctrl-go fork lives in third_party/ and is reached through the go.mod
# replace directive).
FROM golang:1.26 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -buildvcs=false -ldflags="-s -w" -o /out/node ./cmd/node

FROM alpine:3.20
# iptables lets an exit-role node NAT mesh client traffic out of its
# underlay; the node runs as root because it needs CAP_NET_ADMIN.
RUN apk add --no-cache iptables
COPY --from=build /out/node /app/node
EXPOSE 8080/tcp 51820/udp
ENTRYPOINT ["/app/node"]
