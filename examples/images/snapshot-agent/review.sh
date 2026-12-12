#!/bin/sh
set -eu

if [ "$MANTISSA_AGENT_INPUT" = prepare ]
then
    test ! -e review.txt
    echo prepared > review.txt
elif [ "$MANTISSA_AGENT_INPUT" = edit ]
then
    test "$(cat review.txt)" = prepared
    echo "$MANTISSA_AGENT_SESSION_ID" > review.txt
elif [ "$MANTISSA_AGENT_INPUT" = fail ]
then
    echo incomplete > review.txt
    exit 7
else
    test "$(cat review.txt)" = "$MANTISSA_AGENT_INPUT"
fi

cat review.txt
