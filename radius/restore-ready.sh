#!/bin/sh
# Docker readiness contract for a started listener. The entrypoint execs radiusd
# after generating policy; its classic auth/accounting sockets must both be bound.
set -eu
[ "$(cat /proc/1/comm)" = radiusd ]
awk 'FNR>1 && $2 ~ /:0714$/ { auth=1 } FNR>1 && $2 ~ /:0715$/ { acct=1 } END { exit !(auth && acct) }' /proc/net/udp /proc/net/udp6
