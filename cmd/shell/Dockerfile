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

FROM --platform=$TARGETPLATFORM ubuntu:24.04 AS runtime

COPY --from=builder /usr/local/go /usr/local/go

ENV GOROOT=/usr/local/go \
    PATH="/usr/local/go/bin:${PATH}"

# UV
COPY --from=docker.io/astral/uv:latest /uv /uvx /bin/

ENV UV_PYTHON_INSTALL_DIR=/usr/local/lib/python \
    UV_PYTHON_BIN_DIR=/usr/local/bin

RUN uv python install 3.15 --default && \
    chmod -R a+rX /usr/local/lib/python


RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    acl \
    ca-certificates \
    openssh-server \
    openssl \
    login \
    sudo \
    util-linux \
    git && \
    update-ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    ln -s /usr/local/go/bin/go /usr/bin/go && \
    ln -s /usr/local/go/bin/gofmt /usr/bin/gofmt && \
    mkdir -p /run/sshd

# Smoke-check that the locked-down service UID can traverse its workspace
# and edit a regular .bashrc without executable permission.
RUN set -eu; \
    workspace="$(mktemp -d)"; \
    trap 'rm -rf "$workspace"' EXIT; \
    chown 1000:1000 "$workspace"; \
    chmod 0700 "$workspace"; \
    printf '%s\n' 'workspace rc' > "$workspace/.bashrc"; \
    chown 1000:1000 "$workspace/.bashrc"; \
    chmod 0600 "$workspace/.bashrc"; \
    setfacl -m u:65532:rwx -m d:u:65532:rwx "$workspace"; \
    setfacl -m u:65532:rw- "$workspace/.bashrc"; \
    setpriv --reuid=65532 --regid=65532 --clear-groups -- /bin/sh -eu -c \
        'test -x "$1" && test -r "$1/.bashrc" && test -w "$1/.bashrc" && ! test -x "$1/.bashrc" && printf "%s" changed >> "$1/.bashrc"' \
        sh "$workspace"
# Fixed, non-login identity for commands launched from the Hippopotamus shell.
# Keep it outside the dynamic SSH account and its groups, including any DB group.
RUN useradd --uid 65532 --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin --user-group hippo-command && \
    printf '%s\n' \
        'ALL, !hippo-command, !#65532 ALL=(#65532) NOPASSWD: SETENV: /usr/bin/setpriv --no-new-privs -- *' \
        > /etc/sudoers.d/hippopotamus-command && \
    chmod 0440 /etc/sudoers.d/hippopotamus-command && \
    visudo -cf /etc/sudoers.d/hippopotamus-command && \
    sudo -l -U nobody 2>&1 | grep -q '/usr/bin/setpriv' && \
    ! sudo -l -U hippo-command 2>&1 | grep -q 'may run the following commands'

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

# Exercise Go from a normal non-root login shell in the runtime image. The CI
# workflow builds this target for each supported platform.
FROM runtime AS go-runtime-smoke
RUN useradd --create-home --shell /bin/bash go-smoke && \
    su - go-smoke -c 'set -eu; go version | grep -Eq "^go version go1[.]27([.]| )"; test "$(go env GOROOT)" = "/usr/local/go"; mkdir -p "$HOME/go-smoke"; cd "$HOME/go-smoke"; printf "%s\n" "package main" "import \"fmt\"" "func main() { fmt.Println(\"go-runtime-smoke-ok\") }" > main.go; go build -o app main.go; test "$(./app)" = "go-runtime-smoke-ok"'

# Keep the production image as the default target; CI explicitly selects the
# smoke-test target above.
FROM runtime AS final
