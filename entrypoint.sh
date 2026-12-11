#!/bin/bash

sg hippo -c "/opt/go_build_hippopotamus_cmd_admin --admin-password 1234" &

exec "$@"