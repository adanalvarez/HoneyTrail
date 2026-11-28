#!/usr/bin/env bash
# Rebuilds dist/bootstrap for the provided.al2023 runtime (arm64).
# Only needed when you change main.go or want a newer Go/aws-lambda-go:
# a prebuilt binary is committed so deploying does not require Go.
#
# The build is reproducible (pinned toolchain, -trimpath, no build ID), so
# anyone can rebuild and compare the hash with the committed binary.
set -euo pipefail
cd "$(dirname "$0")"

export GOTOOLCHAIN=go1.27.4 CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOFLAGS=-mod=readonly

mkdir -p dist
go build -trimpath -buildvcs=false -tags lambda.norpc \
  -ldflags="-s -w -buildid=" -o dist/bootstrap .

go version -m dist/bootstrap | head -3
sha256sum dist/bootstrap
