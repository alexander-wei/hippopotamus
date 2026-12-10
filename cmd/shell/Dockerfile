FROM lscr.io/linuxserver/openssh-server:latest

COPY ./build/go_build_hippopotamus_cmd_shell /opt/

RUN apk add gcompat
RUN useradd -D -s /opt/go_build_hippopotamus_cmd_shell
