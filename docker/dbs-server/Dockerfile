# Netcap Database Server - Alpine Linux
# Lightweight container for running the database rebuild service

# Build stage
FROM golang:1.27.5-alpine3.24@sha256:b06f2e2c1335c73a9a528db388690cf5190e2d93d1352bfe962ddd2cfc21b968 AS builder
RUN apk upgrade --no-cache && test "$(cat /etc/alpine-release)" = 3.24.4

# Install build dependencies (minimal set for nodpi build)
# protobuf/protobuf-dev are required because types/netcap.pb.go is no longer
# tracked in git (commit 8ba92384) and must be regenerated at build time.
RUN apk add --no-cache git gcc musl-dev protobuf protobuf-dev

# Set working directory
WORKDIR /build

# Copy go modules manifests
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Regenerate protobuf code so it matches types/netcap.proto. types/netcap.pb.go
# was untracked from 8ba92384 until 3dbcc508 re-added it for the release
# archives; it is tracked today, so this overwrites rather than supplies it.
# Use gogofaster to match zeus/commands.yml, and keep --proto_path=types or the
# output lands in types/proto/ and the real file is never updated.
RUN go install github.com/gogo/protobuf/protoc-gen-gogofaster@v1.3.2 \
    && PATH="$PATH:$(go env GOPATH)/bin" \
       protoc --proto_path=types --gogofaster_out=types/. types/netcap.proto

# Build the binary with nodpi + noyara tags. The dbs-server does not need
# DPI or YARA scanning; without `noyara` the build fails because
# yara_x_capi.pc / libyara_x_capi are not installed in this image.
# CGO is needed for libpcap; netcap.sqlite uses the pure Go modernc.org/sqlite.
RUN apk add --no-cache libpcap-dev linux-headers
RUN CGO_ENABLED=1 GOOS=linux go build -tags "nodpi noyara" -a -installsuffix cgo -ldflags="-s -w" -o netcap ./cmd/net

# Runtime stage
FROM alpine:3.24.4@sha256:93b41ef40b1677fce8fcc64ff4af09daddfacf5040afde618bc46c1e2d1cc7d4

LABEL maintainer="Philipp Mieden <dreadl0ck@protonmail.ch>"
LABEL description="Netcap Database Server - Serves and rebuilds netcap databases nightly"

# Install runtime dependencies
RUN apk add --no-cache \
    ca-certificates \
    tzdata \
    curl \
    git \
    git-lfs \
    libpcap \
    && git lfs install

# Create netcap user and group
RUN addgroup -g 1000 netcap && \
    adduser -D -u 1000 -G netcap netcap

# Set working directory
WORKDIR /home/netcap

# Copy binary from builder
COPY --from=builder /build/netcap /usr/local/bin/net
COPY --from=builder /build/LICENSE /usr/share/licenses/netcap/LICENSE
COPY --from=builder /build/legal /usr/share/licenses/netcap/

# Create data directories
RUN mkdir -p /data/netcap-dbs-server && \
    chown -R netcap:netcap /data

# Switch to netcap user
USER netcap

# Expose HTTP port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:8080/health || exit 1

# Set environment variables
ENV NC_CONFIG_ROOT=/data/netcap-dbs-server
ENV NETCAP_DBS_URL=http://localhost:8080

# Volume for persistent data
VOLUME ["/data"]

# Run the database server
CMD ["net", "util", "-serve-dbs", "-serve-addr", ":8080", "-verbose"]
