#!/bin/sh
# SPDX-FileCopyrightText: 2022 Giovanni Dante Grazioli <deroad@kumo.xn--q9jyb4c>
# SPDX-License-Identifier: LGPL-3.0-only

RUN_TEST="$1"

if command -v python3 &> /dev/null ; then
    PYTHON=python3
elif command -v python &> /dev/null ; then
    PYTHON=python
else
    echo "Cannot find python.."
    exit 1
fi

export NAXSI_CFG_PATH=$(realpath naxsi_rules/)
export NAXSI_TMP_PATH=$(realpath nginx-tmp/)
export NAXSI_TST_PATH=$(realpath unit-tests/)

if [ -z "$NAXSI_CFG_PATH" ] || [ -z "$NAXSI_TMP_PATH" ] || [ -z "$NAXSI_TST_PATH" ] ; then
    echo "did you run first ci-build.sh ?"
    exit 1
fi

echo "############################"
echo "      running tests"
echo "############################"

cp -v "$NAXSI_TST_PATH/nginx-ci.conf" "$NAXSI_TMP_PATH/naxsi_ut/nginx.conf"
openssl req -batch -x509 -nodes -days 365 -newkey rsa:2048 -keyout "$NAXSI_TMP_PATH/nginx.key" -out "$NAXSI_TMP_PATH/nginx.crt"

$PYTHON .scripts/naxsi-gen-tests.py
$PYTHON -m unittest discover ./unit-tests/python/ $RUN_TEST -v
