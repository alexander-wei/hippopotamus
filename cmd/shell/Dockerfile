FROM ubuntu:24.04

# Install OpenSSH Server and sudo
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    openssh-server \
    sudo && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /run/sshd

# --- HIPPO BUILDER
COPY ./build/go_build_hippopotamus_cmd_shell /opt/
# TODO admin cli should be owned by root
COPY ./build/go_build_hippopotamus_cmd_admin /opt/
COPY ./entrypoint.sh /opt/
#ARG CUSTOM_SHELL=/opt/go_build_hippopotamus_cmd_shell

RUN useradd -D -s /opt/go_build_hippopotamus_cmd_shell
#
# ...

# Create a non-root user with sudo privileges
ARG USERNAME=hippo
ARG PASSWORD=changeme

# RUN useradd -m -s /bin/bash "${USERNAME}" && \
RUN useradd -m "${USERNAME}" && \
    id "${USERNAME}" && \
    echo "${USERNAME}:${PASSWORD}" | chpasswd && \
    usermod -aG sudo "${USERNAME}" && \
    echo "${USERNAME} ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/${USERNAME}" && \
    chmod 0440 "/etc/sudoers.d/${USERNAME}" && \
    visudo -cf "/etc/sudoers.d/${USERNAME}"

# Disable direct root login for better security
RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin no/' /etc/ssh/sshd_config

EXPOSE 22
EXPOSE 8081

RUN touch /home/${USERNAME}/hippopotamus.db
RUN chown ${USERNAME}:${USERNAME} /home/${USERNAME}/hippopotamus.db
ENTRYPOINT ["/opt/entrypoint.sh"]
WORKDIR "/home/${USERNAME}"

# Run sshd in the foreground
CMD ["/usr/sbin/sshd", "-D"]

