#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: $0 <image> [output-dir]"
    echo ""
    echo "Extract a container image filesystem to a local directory."
    echo "Simulates what node-agent sees when scanning overlay layers."
    echo ""
    echo "Examples:"
    echo "  $0 alpine:latest"
    echo "  $0 gitlab/gitlab-ee:latest /data/extracted-images/gitlab-ee"
    exit 1
}

if [ $# -lt 1 ]; then
    usage
fi

IMAGE="$1"

# Derive a safe directory name from the image
SAFE_NAME=$(echo "$IMAGE" | sed 's|[/:.]|-|g')
OUTPUT_DIR="${2:-/tmp/extracted-${SAFE_NAME}}"

if [ -d "$OUTPUT_DIR" ] && [ "$(ls -A "$OUTPUT_DIR" 2>/dev/null)" ]; then
    echo "Output directory $OUTPUT_DIR already exists and is not empty."
    echo "Remove it first or specify a different directory."
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

CONTAINER_NAME="syft-profiler-extract-$$"

echo "Pulling image: $IMAGE"
docker pull "$IMAGE"

echo "Creating temporary container..."
docker create --name "$CONTAINER_NAME" "$IMAGE" /bin/true

echo "Exporting filesystem to: $OUTPUT_DIR"
docker export "$CONTAINER_NAME" | tar -xf - -C "$OUTPUT_DIR"

echo "Cleaning up temporary container..."
docker rm "$CONTAINER_NAME"

# Show stats
FILE_COUNT=$(find "$OUTPUT_DIR" -type f | wc -l)
DIR_SIZE=$(du -sh "$OUTPUT_DIR" | cut -f1)
echo ""
echo "Done."
echo "  Directory: $OUTPUT_DIR"
echo "  Size: $DIR_SIZE"
echo "  Files: $FILE_COUNT"
