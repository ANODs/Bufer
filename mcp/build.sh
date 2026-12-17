#!/bin/sh
# Собирает расширение Claude Desktop: mcp/bufer.mcpb (manifest.json, icon.png, server/bufer-mcp.mjs).
# Установка — открыть файл двойным щелчком (или `open mcp/bufer.mcpb`).
set -e
cd "$(dirname "$0")"
rm -rf bundle bufer.mcpb
mkdir -p bundle/server
cp manifest.json icon.png bundle/
cp bufer-mcp.mjs ../public/gh.js bundle/server/
(cd bundle && zip -qr ../bufer.mcpb .)
rm -rf bundle
echo "mcp/bufer.mcpb"
