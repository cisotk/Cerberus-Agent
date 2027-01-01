#!/bin/sh
# Installs the CISOTK Cerberus agent on a Linux server with systemd.
#
#   sudo ./packaging/install.sh --api https://... --site https://... --key cer_... --trust FINGERPRINT
#   sudo ./packaging/install.sh --remove
#
# --never 443,51820/udp   ports that must stay open to everybody
# --max-minutes 480       the longest a port may be opened
# --fallback-hours 24     show every port again after 24 hours without CISOTK
#
# It closes nothing by itself. It puts one program in /usr/local/bin, one file in
# /etc/cisotk-cerberus and two systemd services. It creates the user
# "cisotk-cerberus", which can't log in.
set -eu

REPO=https://github.com/cisotk/Cerberus-Agent
BIN=/usr/local/bin/cerberus-agent
CONF=/etc/cisotk-cerberus/agent.conf
UNITS=/etc/systemd/system
STATE=/var/lib/cisotk-cerberus
API='' SITE='' KEY='' TRUST='' NEVER='' MAX='' FALL='' REMOVE=''

die() { echo "cerberus: $*" >&2; exit 1; }
# These go into a settings file: one line, nothing strange.
plain() { case $2 in *[!A-Za-z0-9:/._,-]* | '') die "$1 has a strange character" ;; esac; }

while [ $# -gt 0 ]; do
  case $1 in
    --remove) REMOVE=yes; shift; continue ;;
    --api | --site | --key | --trust | --never | --max-minutes | --fallback-hours) [ $# -ge 2 ] || die "$1 needs a value"; plain "$1" "$2" ;;
    *) die "unknown option $1" ;;
  esac
  case $1 in
    --api) API=$2 ;;
    --site) SITE=$2 ;;
    --key) KEY=$2 ;;
    --trust) TRUST=$2 ;;
    --never) NEVER=$2 ;;
    --max-minutes) MAX=$2 ;;
    --fallback-hours) FALL=$2 ;;
  esac
  shift 2
done
[ "$(id -u)" = 0 ] || die "run it with sudo"
command -v systemctl >/dev/null || die "systemd is needed"
cd "$(dirname "$0")/.."

if [ -n "$REMOVE" ]; then
  systemctl disable --now cisotk-cerberus cisotk-cerberus-boot 2>/dev/null || true
  if [ -x "$BIN" ] && [ -d "$STATE" ]; then "$BIN" off >/dev/null || die "the rules are still there: run  nft delete table inet cerberus  and try again"; fi
  rm -rf "$BIN" "$UNITS/cisotk-cerberus.service" "$UNITS/cisotk-cerberus-boot.service" /etc/cisotk-cerberus "$STATE"
  systemctl daemon-reload
  if id cisotk-cerberus >/dev/null 2>&1; then userdel cisotk-cerberus; fi
  echo "The agent is gone, and every port it closed shows again."
  exit 0
fi

if [ ! -f "$CONF" ]; then
  if [ -z "$API" ] || [ -z "$SITE" ] || [ -z "$KEY" ] || [ -z "$TRUST" ]; then die "copy the whole command from the Cerberus page in CISOTK"; fi
fi
if [ ! -x /usr/sbin/nft ] && [ ! -x /sbin/nft ] && [ ! -x /usr/bin/nft ]; then
  die "nftables is missing. Install it first:  apt install nftables  (or)  dnf install nftables"
fi

# 1. The program: the one next to this script, or built here, or the release.
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
if [ -x ./cerberus-agent ]; then
  cp ./cerberus-agent "$TMP/cerberus-agent"
elif command -v go >/dev/null && CGO_ENABLED=0 go build -trimpath -o "$TMP/cerberus-agent" . 2>/dev/null; then
  echo "Built from the source in this folder."
else
  case $(uname -m) in
    x86_64) ARCH=amd64 ;;
    aarch64 | arm64) ARCH=arm64 ;;
    *) die "no release for $(uname -m): install Go and run this again" ;;
  esac
  FILE=cerberus-agent-linux-$ARCH.tar.gz
  for f in "$FILE" SHA256SUMS; do
    curl -fsSL --proto '=https' -o "$TMP/$f" "$REPO/releases/latest/download/$f" || die "couldn't download $f"
  done
  (cd "$TMP" && grep " $FILE\$" SHA256SUMS | sha256sum -c -) || die "the download doesn't match its checksum"
  tar -xzf "$TMP/$FILE" -C "$TMP" cerberus-agent
fi

# 2. The user, the settings, the services.
id cisotk-cerberus >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin cisotk-cerberus
install -m 0755 "$TMP/cerberus-agent" "$BIN.new"
mv -f "$BIN.new" "$BIN"
if [ -n "$API" ]; then
  install -d -m 0750 -g cisotk-cerberus /etc/cisotk-cerberus
  umask 027
  {
    echo "# Settings of the Cerberus agent. Only root can change them: CISOTK can't."
    echo "api = $API"
    echo "site = $SITE"
    echo "key = $KEY"
    echo "# Security keys that may give orders, besides the ones added in CISOTK by one of these."
    echo "trust = $TRUST"
    echo "${NEVER:+never = $NEVER}"
    echo "${MAX:+max_minutes = $MAX}"
    echo "${FALL:+fallback_hours = $FALL}"
  } | sed '/^$/d' >"$CONF"
  chgrp cisotk-cerberus "$CONF"
  chmod 0640 "$CONF"
  rm -f "$STATE/token" "$STATE/off" # join again, with the new key
fi
install -m 0644 packaging/cisotk-cerberus.service packaging/cisotk-cerberus-boot.service "$UNITS/"
systemctl daemon-reload
systemctl enable cisotk-cerberus cisotk-cerberus-boot >/dev/null 2>&1
systemctl restart cisotk-cerberus

echo "Installed. Nothing is closed yet: the server appears on the Cerberus page within a minute."
echo
echo "Write this down. If you ever lose access, it shows every port again, without CISOTK:"
echo "    sudo cerberus-agent off"
