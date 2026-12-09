#!/usr/bin/env bash
# Installs (or updates) the two proxy tools on an Ubuntu/Debian server, e.g. a Contabo VPS.
#   - Proxy Quality Checker (multi.js)  -> http://SERVER-IP:3000   (password protected)
#   - Single IP checker      (server.js) -> http://SERVER-IP:8080
# It only ADDS two new background services. It does not stop, change or restart anything else
# already running on the server (your other websites keep running).
# Safe to run again any time to update: it keeps your password if you just press Enter.
set -e

APP_DIR="$(cd "$(dirname "$0")" && pwd)"
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
QPORT_WANT=3000
CPORT_WANT=8080
PASS_FILE=/etc/proxy-quality.pass

say() { printf '\n\033[1;34m==> %s\033[0m\n' "$1"; }
fail() { printf '\n\033[1;31mSTOPPED: %s\033[0m\n\n' "$1"; exit 1; }

command -v apt-get >/dev/null 2>&1 || fail "This script supports Ubuntu/Debian servers only."
command -v systemctl >/dev/null 2>&1 || fail "systemd was not found on this server."

say "Checking the programs we need"
if ! command -v curl >/dev/null 2>&1; then $SUDO apt-get update -y && $SUDO apt-get install -y curl; fi

if command -v node >/dev/null 2>&1; then
  NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
  if [ "$NODE_MAJOR" -lt 18 ]; then
    fail "Node.js $(node -v) is already installed and is too old (need 18+). Upgrading it could affect your other website, so this script will not touch it. Send this message to Claude for help."
  fi
  echo "Node.js $(node -v) already installed - leaving it as it is."
else
  echo "Installing Node.js 20..."
  curl -fsSL https://deb.nodesource.com/setup_20.x -o /tmp/nodesource_setup.sh
  if [ -n "$SUDO" ]; then sudo -E bash /tmp/nodesource_setup.sh; else bash /tmp/nodesource_setup.sh; fi
  $SUDO apt-get install -y nodejs
fi
NODE_BIN="$(command -v node)"
echo "curl: $(curl --version | head -n1)"

# Stop our own services first (if this is an update) so their ports count as free
$SUDO systemctl stop proxy-quality ip-checker >/dev/null 2>&1 || true

port_used() { $SUDO ss -ltnH "( sport = :$1 )" 2>/dev/null | grep -q .; }
free_port() { p=$1; while port_used "$p"; do p=$((p+1)); [ "$p" -gt $(( $1 + 50 )) ] && fail "No free port found near $1"; done; echo "$p"; }
QPORT="$(free_port $QPORT_WANT)"
CPORT="$(free_port $CPORT_WANT)"
[ "$CPORT" = "$QPORT" ] && CPORT="$(free_port $((QPORT+1)))"
[ "$QPORT" != "$QPORT_WANT" ] && echo "Port $QPORT_WANT is used by something else on this server - using $QPORT instead."
[ "$CPORT" != "$CPORT_WANT" ] && echo "Port $CPORT_WANT is used by something else on this server - using $CPORT instead."

say "Password for the Proxy Quality Checker page"
OLD_PASS=""
if [ -f "$PASS_FILE" ]; then OLD_PASS="$($SUDO cat "$PASS_FILE")"; fi
while true; do
  if [ -n "$OLD_PASS" ]; then read -r -s -p "Type a NEW password, or just press Enter to keep your current one: " P1 </dev/tty; echo
  else read -r -s -p "Make up a password (you will type it to open the tool): " P1 </dev/tty; echo; fi
  if [ -z "$P1" ] && [ -n "$OLD_PASS" ]; then P1="$OLD_PASS"; break; fi
  [ ${#P1} -lt 6 ] && { echo "Please use at least 6 characters."; continue; }
  read -r -s -p "Type it again: " P2 </dev/tty; echo
  [ "$P1" = "$P2" ] && break
  echo "They did not match, try again."
done
RUN_USER="$(id -un)"
printf '%s' "$P1" | $SUDO tee "$PASS_FILE" >/dev/null
$SUDO chown "$RUN_USER" "$PASS_FILE"
$SUDO chmod 600 "$PASS_FILE"

say "Creating the background services"
$SUDO tee /etc/systemd/system/proxy-quality.service >/dev/null <<EOF
[Unit]
Description=Proxy Quality Checker
After=network.target

[Service]
WorkingDirectory=$APP_DIR
ExecStart=$NODE_BIN $APP_DIR/multi.js
Environment=PORT=$QPORT
Environment=ONLINE=1
Environment=ACCESS_PASSWORD_FILE=$PASS_FILE
Restart=always
RestartSec=3
User=$RUN_USER

[Install]
WantedBy=multi-user.target
EOF

$SUDO tee /etc/systemd/system/ip-checker.service >/dev/null <<EOF
[Unit]
Description=Proxy IP Checker (sticky / rotating)
After=network.target

[Service]
WorkingDirectory=$APP_DIR
ExecStart=$NODE_BIN $APP_DIR/server.js
Environment=PORT=$CPORT
Restart=always
RestartSec=3
User=$RUN_USER

[Install]
WantedBy=multi-user.target
EOF

$SUDO systemctl daemon-reload
$SUDO systemctl enable proxy-quality ip-checker >/dev/null 2>&1
$SUDO systemctl restart proxy-quality ip-checker

if command -v ufw >/dev/null 2>&1 && $SUDO ufw status | grep -q "Status: active"; then
  say "Opening ports $QPORT and $CPORT in the firewall"
  $SUDO ufw allow "$QPORT/tcp" >/dev/null
  $SUDO ufw allow "$CPORT/tcp" >/dev/null
fi

sleep 2
OK=1
for s in proxy-quality ip-checker; do
  if $SUDO systemctl is-active --quiet "$s"; then echo "  $s: running"; else echo "  $s: NOT running"; OK=0; fi
done
[ "$OK" = 1 ] || { $SUDO journalctl -u proxy-quality -u ip-checker -n 20 --no-pager; fail "A service did not start. Send the lines above to Claude."; }

IP="$(curl -s --max-time 5 https://api.ipify.org || hostname -I | awk '{print $1}')"
printf '\n\033[1;32mALL DONE!\033[0m\n\n'
echo "  Proxy Quality Checker : http://$IP:$QPORT    (username: anything, password: the one you just set)"
echo "  Single IP checker     : http://$IP:$CPORT/check?n=10"
echo
echo "  They start automatically, even after the server restarts."
echo
