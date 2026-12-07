#!/bin/bash

if [ ! -f ./env ] ; then
    echo "ERROR. I need env file to start."
    exit 1
fi
. ./env

WD="server-vpn"
IMAGE_NAME="local_server-vpn"
IMAGE_TAG="$1"

if [ -z "$IMAGE_TAG" ] ; then
    echo "Usage:"
    echo "  $0 <IMAGE_TAG>"
    echo "Example - build vpn server version 1:"
    echo "  $0 1"
    echo
    exit 1
fi


docker build -t "$IMAGE_NAME:$IMAGE_TAG" \
    --build-arg WD="$WD" \
    --build-arg IMAGE_NAME="$IMAGE_NAME" \
    --build-arg IMAGE_TAG="$IMAGE_TAG" \
    --build-arg ALPINE_VER="$VPN_ALPINE_VER" \
    -f "$WD/Dockerfile" \
    . \
&& \
echo
docker save "$IMAGE_NAME:$IMAGE_TAG" -o ../images_backup/"${IMAGE_NAME}:${IMAGE_TAG}:$(date '+%y%m%d%H%M%S')".tar
