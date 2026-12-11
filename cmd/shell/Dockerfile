FROM ubuntu:24.04

# Install OpenSSH Server and sudo
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    openssh-server \
    login \
    sudo && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /run/sshd

# --- HIPPO BUILDER
COPY ./build/go_build_hippopotamus_cmd_shell /opt/
COPY ./build/go_build_hippopotamus_cmd_admin /opt/
COPY ./entrypoint.sh /opt/

# Create the SSH account and install runtime credentials only when the container starts.
EXPOSE 22/tcp
EXPOSE 8081/tcp
EXPOSE 49152-65535/tcp

ENTRYPOINT ["/opt/entrypoint.sh"]
WORKDIR "/opt"

# Run sshd in the foreground
CMD ["/usr/sbin/sshd", "-D"]

