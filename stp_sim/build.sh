#!/bin/sh
# Build stp_sim next to this script: C11, libc and Linux headers only.
cd "$(dirname "$0")" && exec ${CC:-gcc} -std=c11 -O2 -g -Wall -Wextra -Werror -o stp_sim stp_sim.c
