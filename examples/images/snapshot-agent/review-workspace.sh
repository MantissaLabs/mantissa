#!/bin/sh
set -eu

if [ "$MANTISSA_AGENT_INPUT" = prepare ]
then
    test ! -e repo/change.txt
    echo prepared > review.txt
    echo original > repo/change.txt
elif [ "$MANTISSA_AGENT_INPUT" = fail ]
then
    echo incomplete > review.txt
    echo modified > repo/change.txt
    sync
    exit 7
elif [ "$MANTISSA_AGENT_INPUT" = cancel ]
then
    echo interrupted > review.txt
    echo cancelled > repo/change.txt
    sync
    echo ready

    # Give the operator five minutes to cancel. A timeout must discard the private edits too.
    sleep 300
    exit 1
else
    test "$(cat review.txt)" = prepared
    test "$(cat repo/change.txt)" = "$MANTISSA_AGENT_INPUT"
fi

cat review.txt repo/change.txt
