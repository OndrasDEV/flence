#!/bin/sh
set -eu

input=/input/input.blob
target=/scratch/input.blob
trace=/scratch/strace.log

if [ ! -f "$input" ]; then
    echo "flence-runtime: /input/input.blob is missing" >&2
    exit 125
fi

mkdir -p /scratch/tmp
cp "$input" "$target"
chmod 0500 "$target"

magic=$(od -An -tx1 -N4 "$target" | tr -d ' \n')
status=0
case "$magic" in
    7f454c46)
        timeout --kill-after=1s 16s strace -f -qq -s 256 -o "$trace" "$target" "$@" || status=$?
        ;;
    4d5a*)
        timeout --kill-after=1s 16s strace -f -qq -s 256 -o "$trace" wine "$target" "$@" || status=$?
        ;;
    *)
        echo "flence-runtime: unsupported executable signature $magic" >&2
        exit 126
        ;;
esac

if [ -f "$trace" ]; then
    echo "--- flence strace ---" >&2
    cat "$trace" >&2
fi

# This must be the final stderr record. The host uses it to distinguish a
# target exit from Docker/entrypoint failures and checks it against `docker
# run`'s status before committing a result.
printf '\nFLENCE_RUNTIME_RESULT:v1:%s\n' "$status" >&2
exit "$status"
