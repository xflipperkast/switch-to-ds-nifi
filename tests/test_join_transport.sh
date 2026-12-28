#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"/../..
mkdir -p build
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -fsanitize=undefined -fno-sanitize-recover=all \
    tools/nifi/test_join_transport.c -o build/nifi-join-transport-test
build/nifi-join-transport-test