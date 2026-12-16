# Build inside the target platform so cgo/SQLite binaries match the image architecture.
FROM --platform=$TARGETPLATFORM golang:1.27 AS builder
ARG HIPPO_VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN mkdir -p /out && \
    CGO_ENABLED=1 go build -ldflags "-X hippopotamus.Version=${HIPPO_VERSION}" -o /out/go_build_hippopotamus_cmd_shell ./cmd/shell && \
    CGO_ENABLED=1 go build -ldflags "-X hippopotamus.Version=${HIPPO_VERSION}" -o /out/go_build_hippopotamus_cmd_admin ./cmd/admin

FROM --platform=$TARGETPLATFORM ubuntu:24.04

# UV
COPY --from=docker.io/astral/uv:latest /uv /uvx /bin/

ENV UV_PYTHON_INSTALL_DIR=/usr/local/lib/python \
    UV_PYTHON_BIN_DIR=/usr/local/bin

RUN uv python install 3.15 --default && \
    chmod -R a+rX /usr/local/lib/python


RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    openssh-server \
    openssl \
    login \
    sudo \
    golang-1.27 \
    git && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /run/sshd

COPY --from=builder /out/go_build_hippopotamus_cmd_shell /opt/
COPY --from=builder /out/go_build_hippopotamus_cmd_admin /opt/
COPY ./entrypoint.sh /opt/

# Create the SSH account and install runtime credentials only when the container starts.
EXPOSE 22/tcp
EXPOSE 8081/tcp
EXPOSE 49152-65535/tcp

ENTRYPOINT ["/opt/entrypoint.sh"]
WORKDIR "/opt"

# Run sshd in the foreground
CMD ["/usr/sbin/sshd", "-D"]
