# Stage node image: static node binary in a minimal Alpine runtime.
# Build context is the repository root (the awgctrl-go fork lives in
# third_party/ and is reached through the go.mod replace directive).
FROM golang:1.26 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -buildvcs=false -o /out/node ./cmd/node

FROM alpine:3.20
# iptables: the exit node NATs mesh client traffic out of its underlay.
RUN apk add --no-cache iptables
COPY --from=build /out/node /app/node
ENTRYPOINT ["/app/node"]
