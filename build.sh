#!/bin/bash
set -e

APP_NAME="box"
VERSION="1.0.0"
BUILD_DIR="build"
GO="go"

# 目标架构
ARCH="${1:-arm64}"

case "$ARCH" in
    arm64|aarch64)
        GOARCH="arm64"
        ;;
    arm|armv7)
        GOARCH="arm"
        export GOARM="7"
        ;;
    amd64|x86_64)
        GOARCH="amd64"
        ;;
    386|i386|i686)
        GOARCH="386"
        ;;
    *)
        echo "Usage: $0 [arm64|arm|amd64|386]"
        exit 1
        ;;
esac

echo "Building box v${VERSION} for android/${GOARCH}..."

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

GOOS=android GOARCH="$GOARCH" CGO_ENABLED=0 \
    $GO build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
    -o "$BUILD_DIR/$APP_NAME" ./cmd/box/

chmod +x "$BUILD_DIR/$APP_NAME"

SIZE=$(du -h "$BUILD_DIR/$APP_NAME" | cut -f1)
echo ""
echo "Build complete: $BUILD_DIR/$APP_NAME ($SIZE)"
echo ""
echo "Install to device:"
echo "  adb push $BUILD_DIR/$APP_NAME /data/adb/box/bin/box"
echo "  adb shell chmod 755 /data/adb/box/bin/box"
echo ""
echo "Or install from Termux:"
echo "  cp $BUILD_DIR/$APP_NAME /data/adb/box/bin/box"
echo "  chmod 755 /data/adb/box/bin/box"