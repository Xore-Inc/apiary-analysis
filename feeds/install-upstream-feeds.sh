#!/usr/bin/env bash
# Installs the scheduled upstream feed sync (#4339) on the homeserver: the feed
# scripts under /usr/local/libexec/apiary-feeds (root-owned copies; systemd
# cannot execute from /home under SELinux), the apiary-sigma image (pySigma,
# hash-pinned), and the daily / weekly / Sigma-run timers. Re-run after a
# `git pull` that changes any of them. Files it replaces are kept as
# <file>.bak-feeds-<UTC timestamp>.
#
#   sudo feeds/install-upstream-feeds.sh            # install + enable timers
#   sudo feeds/install-upstream-feeds.sh --no-start # install, enable, do not run now
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"
bin=/usr/local/libexec/apiary-feeds
units=/etc/systemd/system
ts=$(date -u +%Y%m%dT%H%M%SZ)
start=1
[ "${1:-}" = "--no-start" ] && start=0

# The host's file check takes a planned write as planned when it was announced
# first (APIARY ops/host-baseline, #5178). No check on the host: nothing to do.
guard=/usr/local/libexec/apiary-host-guard
announce() { # announce <path> --from F --mode M | --dir --mode M | --link T | --backup-of F
  [ ! -x "$guard" ] || sudo -n "$guard" announce "$@" ||
    echo "note: not announced to the file check: $1" >&2
}

backup_install() { # backup_install <mode> <src> <dst>
  if [ -e "$3" ] && ! cmp -s "$2" "$3"; then
    announce "$3.bak-feeds-$ts" --backup-of "$3"
    sudo -n cp -p "$3" "$3.bak-feeds-$ts"
  fi
  announce "$3" --from "$2" --mode "$1"
  sudo -n install -m "$1" -o root -g root "$2" "$3"
}

install_dir() { # install_dir <dir>...
  local d
  for d in "$@"; do
    [ -d "$d" ] || announce "$d" --dir --mode 0755
    sudo -n install -d -m 0755 -o root -g root "$d"
  done
}

install_dir "$bin" /var/lib/apiary/knowledge /var/lib/apiary/rules
for f in upstream-knowledge-sync.py upstream-rule-feeds.py upstream-reputation-feeds.py sigma_feeds.py; do
  backup_install 0644 "$here/$f" "$bin/$f"
done
backup_install 0755 "$here/apiary-feeds-run.sh" "$bin/apiary-feeds-run.sh"
# Our own Sigma rules, next to sigma_feeds.py which reads them.
install_dir "$bin/sigma-rules"
for f in "$here"/sigma-rules/*.yml; do
  backup_install 0644 "$f" "$bin/sigma-rules/$(basename "$f")"
done

# The Sigma image, tagged by the hash of what it is built from, so a changed
# requirements file is a new image and an unchanged one is not rebuilt.
tag=$(cat "$repo/sigma-image/Dockerfile" "$repo/sigma-image/requirements.txt" | sha256sum | cut -c1-12)
image="apiary-sigma:$tag"
if ! sudo -n docker image inspect "$image" >/dev/null 2>&1; then
  sudo -n docker build -q -t "$image" "$repo/sigma-image" >/dev/null
fi
printf '%s\n' "$image" >"/tmp/apiary-sigma-image.$$"
backup_install 0644 "/tmp/apiary-sigma-image.$$" "$bin/sigma-image"
rm -f "/tmp/apiary-sigma-image.$$"

# The fleet's own addresses and domains, from the stacks' .env files (the same
# HONEYPOT_SELF_IPS / ES_HOME_NET / PUBLIC_IP / HONEYPOT_DOMAIN the deployment
# already uses). The reputation feeds never look these up and never load a
# blocklist row that covers them. Values are public-address and domain names of
# our own fleet; the files are not secret but are not committed either.
# /etc/apiary/feeds-own-ips.extra is the operator's own list (the VPS's public
# addresses, which no stack on this host knows) and is never touched here.
# A range stays a range (our whole prefix is ours); of this host's interfaces the
# address, for IPv6 the /64 it changes in.
own_ips=$({
  ip -o addr show scope global | awk '{print $4}' | sed -E '/:/!s#/.*##; /:/s#/[0-9]+$#/64#'
  sudo -n sh -c 'cat /var/dockge/stacks/*/.env 2>/dev/null' | sed -n -E 's/^(HONEYPOT_SELF_IPS|ES_HOME_NET|PUBLIC_IP)=(.*)$/\2/p'
} | tr ',' '\n' | sed -E "s/[][ \"'!]//g" | grep -E '^[0-9a-fA-F:.]+(/[0-9]{1,3})?$' | sort -u || true)
# At least one public address, here or in the operator's own list.
{
  printf '%s\n' "$own_ips"
  sudo -n cat /etc/apiary/feeds-own-ips.extra 2>/dev/null || true
} |
  grep -E '^[[:space:]]*([23][0-9a-fA-F]{3}:|[0-9]+\.[0-9.]+)' |
  grep -vE '^[[:space:]]*(0|10|127|169\.254|192\.168|172\.(1[6-9]|2[0-9]|3[01])|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7]))\.' >/dev/null || {
    echo "no own public address found: without one in the list no reputation lookup runs" >&2; exit 1
  }
own_domains=$(sudo -n sh -c 'cat /var/dockge/stacks/*/.env 2>/dev/null' | sed -n -E 's/^(HONEYPOT_DOMAIN|KEYCLOAK_PUBLIC_DOMAIN|CANARY_PUBLIC_HOSTNAME)=(.*)$/\2/p' | grep -E '^[A-Za-z0-9.-]+\.[A-Za-z]+$' | tr 'A-Z' 'a-z' | sort -u || true)
own_tmp=$(mktemp -d)
printf '%s\n' "$own_ips" >"$own_tmp/ips"
printf '%s\n' "$own_domains" >"$own_tmp/domains"
backup_install 0644 "$own_tmp/ips" /etc/apiary/feeds-own-ips
backup_install 0644 "$own_tmp/domains" /etc/apiary/feeds-own-domains
rm -f "$own_tmp/ips" "$own_tmp/domains"
rmdir "$own_tmp"

for u in apiary-feeds-daily apiary-feeds-weekly apiary-sigma-run apiary-reputation-lookup; do
  backup_install 0644 "$here/$u.service" "$units/$u.service"
  backup_install 0644 "$here/$u.timer" "$units/$u.timer"
done
sudo -n systemctl daemon-reload
for u in apiary-feeds-daily apiary-feeds-weekly apiary-sigma-run apiary-reputation-lookup; do
  [ -L "$units/timers.target.wants/$u.timer" ] ||
    announce "$units/timers.target.wants/$u.timer" --link "$units/$u.timer"
done
sudo -n systemctl enable apiary-feeds-daily.timer apiary-feeds-weekly.timer apiary-sigma-run.timer apiary-reputation-lookup.timer
if [ "$start" = 1 ]; then
  sudo -n systemctl start apiary-feeds-daily.timer apiary-feeds-weekly.timer apiary-sigma-run.timer apiary-reputation-lookup.timer
fi
echo "upstream feeds installed: $bin, $image, timers $(systemctl list-timers --all --no-legend 'apiary-feeds-*' 'apiary-sigma-*' 'apiary-reputation-*' | wc -l)"
