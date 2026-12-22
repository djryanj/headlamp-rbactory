#!/bin/bash
# .devcontainer/post-create.sh
# Runs once when the container is created. Safe to re-run.

set -euo pipefail

WORKSPACE="$(pwd)"
KIND_VERSION="v0.30.0"

echo "[INFO] Fixing ownership of the node_modules volume (created root-owned)..."
sudo chown node:node "${WORKSPACE}/node_modules"

echo "[INFO] Marking the workspace as a safe git directory (bind mount from the host)..."
git config --global --add safe.directory "${WORKSPACE}"

echo "[INFO] Installing dependencies from package-lock.json (npm ci)..."
npm ci

echo "[INFO] Installing kind ${KIND_VERSION}..."
if ! command -v kind >/dev/null || [ "$(kind version | awk '{print $2}')" != "${KIND_VERSION}" ]; then
  case "$(uname -m)" in
    x86_64) ARCH=amd64 ;;
    aarch64 | arm64) ARCH=arm64 ;;
    *) echo "[ERROR] Unsupported architecture: $(uname -m)"; exit 1 ;;
  esac
  TMP="$(mktemp -d)"
  curl -fsSL -o "${TMP}/kind" "https://kind.sigs.k8s.io/dl/${KIND_VERSION}/kind-linux-${ARCH}"
  curl -fsSL -o "${TMP}/kind.sha256sum" "https://kind.sigs.k8s.io/dl/${KIND_VERSION}/kind-linux-${ARCH}.sha256sum"
  # The published checksum file names the binary "kind-linux-<arch>"; compare hashes only.
  EXPECTED="$(awk '{print $1}' "${TMP}/kind.sha256sum")"
  ACTUAL="$(sha256sum "${TMP}/kind" | awk '{print $1}')"
  if [ "${EXPECTED}" != "${ACTUAL}" ]; then
    echo "[ERROR] kind checksum mismatch: expected ${EXPECTED}, got ${ACTUAL}"
    exit 1
  fi
  sudo install -m 0755 "${TMP}/kind" /usr/local/bin/kind
  rm -rf "${TMP}"
fi

echo "[SUCCESS] Container ready. Versions:"
node --version
npm --version
kubectl version --client 2>/dev/null | head -1
kind version
docker --version
