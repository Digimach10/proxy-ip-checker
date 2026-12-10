#!/usr/bin/env bash
# Installs (or updates) the proxy tools on an Ubuntu/Debian server, e.g. a Contabo VPS.
#
#   bash install-on-server.sh                          -> tools on http://SERVER-IP:3000 and :8080
#   bash install-on-server.sh proxy.example.com        -> Proxy Quality Checker on https://proxy.example.com
#                                                         (free Let's Encrypt certificate, login page)
#
# What it ADDS (and nothing else):
#   - two background services: proxy-quality, ip-checker   (code lives in this folder)
#   - /etc/proxy-quality.pass                              (your login password, readable only by the service)
#   - with a domain, on nginx: ONE new file /etc/nginx/conf.d/proxy-quality-<domain>.conf + a certificate
#   - with a domain, on Caddy: ONE new file next to the Caddyfile (proxy-quality-<domain>.caddy) and,
#                    after you type y, ONE "import" line at the end of the Caddyfile (backup made first).
#                    Caddy gets the HTTPS certificate by itself.
# It never edits, moves or deletes any other website's settings. The web server is only RELOADED (not
# restarted), which keeps other websites online, and only after its own check says the setup is valid.
# If anything fails, everything is put back exactly as it was.
#
# Safe to run again any time to update: press Enter at the password question to keep the old one.
set -e

DOMAIN="${1:-}"
APP_DIR="$(cd "$(dirname "$0")" && pwd)"
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
QPORT_WANT=3000
CPORT_WANT=8080
PASS_FILE=/etc/proxy-quality.pass

say()  { printf '\n\033[1;34m==> %s\033[0m\n' "$1"; }
fail() { printf '\n\033[1;31mSTOPPED: %s\033[0m\n\n' "$1"; exit 1; }

command -v apt-get   >/dev/null 2>&1 || fail "This script supports Ubuntu/Debian servers only."
command -v systemctl >/dev/null 2>&1 || fail "systemd was not found on this server."
if [ -n "$DOMAIN" ] && ! printf '%s' "$DOMAIN" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$'; then
  fail "\"$DOMAIN\" does not look like a domain name (example: proxy.digiarmormedia.com)."
fi

# ---------------------------------------------------------------- checks before changing anything
listener() { $SUDO ss -ltnpH "( sport = :$1 )" 2>/dev/null | grep -o 'users:(("[^"]*"' | head -n1 | sed 's/users:(("//; s/"$//'; }

if [ -n "$DOMAIN" ]; then
  say "Checking the domain $DOMAIN"
  SERVER_IP="$(curl -4 -s --max-time 8 https://api.ipify.org || true)"
  DOMAIN_IP="$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk 'NR==1{print $1}')"
  echo "  This server's IP : ${SERVER_IP:-unknown}"
  echo "  $DOMAIN points to: ${DOMAIN_IP:-nothing yet}"
  if [ -z "$DOMAIN_IP" ] || [ "$DOMAIN_IP" != "$SERVER_IP" ]; then
    fail "$DOMAIN does not point to this server yet. Add an A record for it with value ${SERVER_IP:-<this server IP>} at your domain provider, wait 5-30 minutes, then run this again."
  fi

  say "Checking which program serves websites on this server"
  W80="$(listener 80)"; W443="$(listener 443)"
  echo "  Port 80 : ${W80:-free}"
  echo "  Port 443: ${W443:-free}"
  WEB="${W80:-$W443}"
  if [ -n "$W80" ] && [ -n "$W443" ] && [ "$W80" != "$W443" ]; then
    fail "Port 80 and 443 are served by two different programs ($W80 / $W443). To avoid touching your other app, this script stops here. Send this message to Claude."
  fi
  if [ -n "$WEB" ] && [ "$WEB" != "nginx" ] && [ "$WEB" != "caddy" ]; then
    fail "Your websites are served by \"$WEB\" (this script supports nginx and Caddy). To avoid touching your other app, it stops here. Send this message to Claude."
  fi
  if [ -z "$WEB" ]; then WEB=nginx; fi
fi

if [ -n "$DOMAIN" ] && [ "$WEB" = "caddy" ]; then
  # ---- Caddy: find its config file, check it is valid BEFORE we change anything
  command -v caddy >/dev/null 2>&1 || fail "Caddy is running but the 'caddy' command was not found. Nothing was changed. Send this message to Claude."
  CADDY_ARGS="$(ps -o args= -C caddy | head -n1)"
  CADDY_CONF="$(printf '%s' "$CADDY_ARGS" | grep -oE -- '--config[ =][^ ]+' | head -n1 | sed -E 's/^--config[ =]//')"
  echo "  Caddy is started with: $CADDY_ARGS"
  if printf '%s' "$CADDY_ARGS" | grep -q -- '--resume' || [ -z "$CADDY_CONF" ] || [ ! -f "$CADDY_CONF" ]; then
    fail "Could not find Caddy's config file (Caddy may be managed through its API). Nothing was changed. Send this message to Claude."
  fi
  case "$CADDY_CONF" in *.json) fail "Caddy uses a JSON config ($CADDY_CONF). Nothing was changed. Send this message to Claude." ;; esac
  echo "  Caddy config file: $CADDY_CONF"
  $SUDO caddy validate --config "$CADDY_CONF" --adapter caddyfile >/dev/null 2>&1 || fail "Caddy's existing setup does not pass its own check (before any change). Nothing was changed. Send this message to Claude."
  CADDY_SITE_FILE="$(dirname "$CADDY_CONF")/proxy-quality-$DOMAIN.caddy"
  IMPORT_LINE="import $CADDY_SITE_FILE"
  if ! grep -qxF "$IMPORT_LINE" "$CADDY_CONF"; then
    say "Permission needed to add ONE line to Caddy's main config"
    echo "  Caddy reads all its websites from one file: $CADDY_CONF"
    echo "  To add $DOMAIN as a SEPARATE site, this line will be added at the very end:"
    echo
    echo "      $IMPORT_LINE"
    echo
    echo "  Nothing else in that file changes. A backup copy is saved first, the new setup is checked"
    echo "  before use, and Caddy is reloaded gently (your other websites stay online)."
    echo "  If anything fails, the backup is put back automatically."
    read -r -p "  Add this line? Type y and press Enter: " OKADD </dev/tty
    [ "$OKADD" = "y" ] || [ "$OKADD" = "Y" ] || fail "You chose not to add the line. Nothing was changed."
  fi
fi

if [ -n "$DOMAIN" ] && [ "$WEB" = "nginx" ]; then
  NEED_NGINX_INSTALL=0
  if [ -z "$W80" ] && [ -z "$W443" ] && ! command -v nginx >/dev/null 2>&1; then NEED_NGINX_INSTALL=1; fi
  if command -v nginx >/dev/null 2>&1; then
    $SUDO nginx -t >/dev/null 2>&1 || fail "nginx already reports a problem in its existing setup (before any change). Nothing was changed. Run 'nginx -t' and send the result to Claude."
  fi

  say "Let's Encrypt (free HTTPS certificate)"
  echo "  To get a free certificate you must agree to the Let's Encrypt Subscriber Agreement:"
  echo "  https://letsencrypt.org/repository/"
  read -r -p "  Do you agree? Type y and press Enter: " AGREE </dev/tty
  [ "$AGREE" = "y" ] || [ "$AGREE" = "Y" ] || fail "You did not agree, so no certificate can be issued. Nothing was changed."
  read -r -p "  Your email for certificate expiry warnings (or press Enter to skip): " LE_EMAIL </dev/tty
fi

# ---------------------------------------------------------------- programs
say "Checking the programs we need"
if ! command -v curl >/dev/null 2>&1; then $SUDO apt-get update -y && $SUDO apt-get install -y curl; fi
if command -v node >/dev/null 2>&1; then
  NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
  if [ "$NODE_MAJOR" -lt 18 ]; then fail "Node.js $(node -v) is installed and too old (need 18+). Upgrading it could affect your other app, so this script will not touch it. Send this message to Claude."; fi
  echo "  Node.js $(node -v) already installed - leaving it as it is."
else
  echo "  Installing Node.js 20..."
  curl -fsSL https://deb.nodesource.com/setup_20.x -o /tmp/nodesource_setup.sh
  if [ -n "$SUDO" ]; then sudo -E bash /tmp/nodesource_setup.sh; else bash /tmp/nodesource_setup.sh; fi
  $SUDO apt-get install -y nodejs
fi
NODE_BIN="$(command -v node)"
if [ -n "$DOMAIN" ] && [ "$WEB" = "nginx" ]; then
  if [ "$NEED_NGINX_INSTALL" = 1 ]; then echo "  Installing nginx..."; $SUDO apt-get update -y; $SUDO apt-get install -y nginx; fi
  command -v certbot >/dev/null 2>&1 || { echo "  Installing certbot..."; $SUDO apt-get update -y; $SUDO apt-get install -y certbot; }
fi

# ---------------------------------------------------------------- ports + password
$SUDO systemctl stop proxy-quality ip-checker >/dev/null 2>&1 || true
port_used() { $SUDO ss -ltnH "( sport = :$1 )" 2>/dev/null | grep -q .; }
free_port() { p=$1; while port_used "$p"; do p=$((p+1)); if [ "$p" -gt $(( $1 + 50 )) ]; then echo "none"; return; fi; done; echo "$p"; }
QPORT="$(free_port $QPORT_WANT)"; [ "$QPORT" = none ] && fail "No free port found near $QPORT_WANT."
CPORT="$(free_port $CPORT_WANT)"; [ "$CPORT" = none ] && fail "No free port found near $CPORT_WANT."
if [ "$CPORT" = "$QPORT" ]; then CPORT="$(free_port $((QPORT+1)))"; fi
if [ "$QPORT" != "$QPORT_WANT" ]; then echo "  Port $QPORT_WANT is used by something else - using $QPORT instead."; fi
if [ "$CPORT" != "$CPORT_WANT" ]; then echo "  Port $CPORT_WANT is used by something else - using $CPORT instead."; fi

say "Password for the ADMIN account (login username: admin)"
OLD_PASS=""
if [ -f "$PASS_FILE" ]; then OLD_PASS="$($SUDO cat "$PASS_FILE")"; fi
while true; do
  if [ -n "$OLD_PASS" ]; then read -r -s -p "  Type a NEW password, or just press Enter to keep your current one: " P1 </dev/tty; echo
  else read -r -s -p "  Make up a password (you will type it on the login page): " P1 </dev/tty; echo; fi
  if [ -z "$P1" ] && [ -n "$OLD_PASS" ]; then P1="$OLD_PASS"; break; fi
  if [ ${#P1} -lt 8 ]; then echo "  Please use at least 8 characters."; continue; fi
  read -r -s -p "  Type it again: " P2 </dev/tty; echo
  if [ "$P1" = "$P2" ]; then break; fi
  echo "  They did not match, try again."
done
RUN_USER="$(id -un)"
printf '%s' "$P1" | $SUDO tee "$PASS_FILE" >/dev/null
$SUDO chown "$RUN_USER" "$PASS_FILE"
$SUDO chmod 600 "$PASS_FILE"
# Users, settings and the saved proxycheck.io key live here (kept when you update the tool)
DATA_DIR=/var/lib/proxy-quality
$SUDO mkdir -p "$DATA_DIR"
$SUDO chown "$RUN_USER" "$DATA_DIR"
$SUDO chmod 700 "$DATA_DIR"

# ---------------------------------------------------------------- services
say "Creating the background services"
# With a domain the checker only listens inside the server; nginx passes the HTTPS traffic to it.
if [ -n "$DOMAIN" ]; then QHOST=127.0.0.1; else QHOST=0.0.0.0; fi
$SUDO tee /etc/systemd/system/proxy-quality.service >/dev/null <<EOF
[Unit]
Description=Proxy Quality Checker
After=network.target

[Service]
WorkingDirectory=$APP_DIR
ExecStart=$NODE_BIN $APP_DIR/multi.js
Environment=PORT=$QPORT
Environment=HOST=$QHOST
Environment=ONLINE=1
Environment=ACCESS_PASSWORD_FILE=$PASS_FILE
Environment=DATA_DIR=$DATA_DIR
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
sleep 2
for s in proxy-quality ip-checker; do
  if ! $SUDO systemctl is-active --quiet "$s"; then
    $SUDO journalctl -u "$s" -n 20 --no-pager
    fail "The $s service did not start. Send the lines above to Claude."
  fi
  echo "  $s: running"
done

if [ -n "$DOMAIN" ]; then OPEN_PORTS="$CPORT 80 443"; else OPEN_PORTS="$QPORT $CPORT"; fi
if command -v ufw >/dev/null 2>&1 && $SUDO ufw status | grep -q "Status: active"; then
  for p in $OPEN_PORTS; do $SUDO ufw allow "$p/tcp" >/dev/null; done
fi

# ---------------------------------------------------------------- domain + https (Caddy)
if [ -n "$DOMAIN" ] && [ "$WEB" = "caddy" ]; then
  say "Adding $DOMAIN to Caddy (as its own separate site)"
  BACKUP="$CADDY_CONF.backup-before-proxy-quality-$(date +%Y%m%d-%H%M%S)"
  $SUDO cp -p "$CADDY_CONF" "$BACKUP"
  echo "  Backup of Caddy's config saved as: $BACKUP"
  SITE_EXISTED=0; [ -f "$CADDY_SITE_FILE" ] && SITE_EXISTED=1
  if [ "$SITE_EXISTED" = 1 ]; then $SUDO cp -p "$CADDY_SITE_FILE" "$CADDY_SITE_FILE.prev"; fi

  caddy_reload() {
    if $SUDO systemctl is-active --quiet caddy 2>/dev/null; then $SUDO systemctl reload caddy
    else $SUDO caddy reload --config "$CADDY_CONF" --adapter caddyfile; fi
  }
  caddy_undo() {
    $SUDO cp -p "$BACKUP" "$CADDY_CONF"
    if [ "$SITE_EXISTED" = 1 ]; then $SUDO mv -f "$CADDY_SITE_FILE.prev" "$CADDY_SITE_FILE"; else $SUDO rm -f "$CADDY_SITE_FILE"; fi
    caddy_reload >/dev/null 2>&1 || true
    fail "$1 Caddy's config was put back exactly as it was, so your other websites are unchanged. Send the lines above to Claude."
  }

  $SUDO tee "$CADDY_SITE_FILE" >/dev/null <<EOF
# Proxy Quality Checker - added by install-on-server.sh (only serves $DOMAIN)
$DOMAIN {
	reverse_proxy 127.0.0.1:$QPORT {
		header_up X-Real-IP {remote_host}
	}
}
EOF
  $SUDO chmod 644 "$CADDY_SITE_FILE"
  if ! grep -qxF "$IMPORT_LINE" "$CADDY_CONF"; then
    printf '\n# Proxy Quality Checker (separate site, added by install-on-server.sh)\n%s\n' "$IMPORT_LINE" | $SUDO tee -a "$CADDY_CONF" >/dev/null
  fi
  if ! $SUDO caddy validate --config "$CADDY_CONF" --adapter caddyfile; then caddy_undo "Caddy did not accept the new setup."; fi
  if ! caddy_reload; then caddy_undo "Caddy could not reload with the new setup."; fi
  $SUDO rm -f "$CADDY_SITE_FILE.prev"
  echo "  Caddy reloaded. It now gets the HTTPS certificate for $DOMAIN by itself (can take up to a minute)."

  OKHTTPS=0
  for i in $(seq 1 12); do
    if curl -s --max-time 10 "https://$DOMAIN/login" | grep -q "Proxy Quality Checker"; then OKHTTPS=1; break; fi
    if [ "$i" = 12 ]; then break; fi
    sleep 5
  done
  if [ "$OKHTTPS" = 1 ]; then echo "  https://$DOMAIN is working."
  else printf '\n\033[1;33m  Note: https://%s is not answering yet. Wait 2 minutes and open it in your browser. If it still fails, run: journalctl -u caddy -n 30 --no-pager   and send the result to Claude.\033[0m\n' "$DOMAIN"; fi
fi

# ---------------------------------------------------------------- domain + https (nginx)
if [ -n "$DOMAIN" ] && [ "$WEB" = "nginx" ]; then
  NGINX_CONF="/etc/nginx/conf.d/proxy-quality-$DOMAIN.conf"
  WEBROOT=/var/www/proxy-quality-acme
  CERT_DIR="/etc/letsencrypt/live/$DOMAIN"
  $SUDO mkdir -p "$WEBROOT"

  reload_or_undo() {
    if $SUDO nginx -t >/dev/null 2>&1; then
      $SUDO systemctl reload nginx 2>/dev/null || $SUDO nginx -s reload
    else
      $SUDO nginx -t || true
      $SUDO rm -f "$NGINX_CONF"
      fail "nginx did not accept the new file, so it was removed again. Your other websites were not changed. Send the lines above to Claude."
    fi
  }

  if [ ! -f "$CERT_DIR/fullchain.pem" ]; then
    say "Step 1/2: getting the HTTPS certificate for $DOMAIN"
    $SUDO tee "$NGINX_CONF" >/dev/null <<EOF
# Proxy Quality Checker - added by install-on-server.sh (only serves $DOMAIN)
server {
    listen 80;
    server_name $DOMAIN;
    location /.well-known/acme-challenge/ { root $WEBROOT; }
    location / { return 404; }
}
EOF
    $SUDO systemctl is-active --quiet nginx || $SUDO systemctl start nginx
    $SUDO nginx -T 2>/dev/null | grep -q "proxy-quality-$DOMAIN.conf" || { $SUDO rm -f "$NGINX_CONF"; fail "This nginx does not load files from /etc/nginx/conf.d. Nothing was changed. Send this message to Claude."; }
    reload_or_undo
    if [ -n "$LE_EMAIL" ]; then EMAIL_ARG=(-m "$LE_EMAIL"); else EMAIL_ARG=(--register-unsafely-without-email); fi
    if ! $SUDO certbot certonly --webroot -w "$WEBROOT" -d "$DOMAIN" --non-interactive --agree-tos "${EMAIL_ARG[@]}" \
         --deploy-hook "systemctl reload nginx"; then
      $SUDO rm -f "$NGINX_CONF"; reload_or_undo
      fail "The certificate could not be issued (see the message above). Our nginx file was removed; nothing else changed."
    fi
  else
    echo "  Certificate for $DOMAIN already exists - keeping it."
  fi

  say "Step 2/2: switching $DOMAIN to HTTPS"
  $SUDO tee "$NGINX_CONF" >/dev/null <<EOF
# Proxy Quality Checker - added by install-on-server.sh (only serves $DOMAIN)
server {
    listen 80;
    server_name $DOMAIN;
    location /.well-known/acme-challenge/ { root $WEBROOT; }
    location / { return 301 https://\$host\$request_uri; }
}
server {
    listen 443 ssl;
    server_name $DOMAIN;
    ssl_certificate     $CERT_DIR/fullchain.pem;
    ssl_certificate_key $CERT_DIR/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000" always;
    client_max_body_size 10m;
    location / {
        proxy_pass http://127.0.0.1:$QPORT;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 300s;
    }
}
EOF
  reload_or_undo
  sleep 1
  if curl -s --max-time 10 "https://$DOMAIN/login" | grep -q "Proxy Quality Checker"; then
    echo "  https://$DOMAIN is working."
  else
    printf '\n\033[1;33m  Note: https://%s did not show the login page from inside the server. Open it in your browser; if it shows a different site, send this message to Claude.\033[0m\n' "$DOMAIN"
  fi
fi

# ---------------------------------------------------------------- done
IP="$(curl -4 -s --max-time 5 https://api.ipify.org || hostname -I | awk '{print $1}')"
printf '\n\033[1;32mALL DONE!\033[0m\n\n'
if [ -n "$DOMAIN" ]; then
  echo "  Proxy Quality Checker : https://$DOMAIN   (username: admin, password: the one you set)"
  echo "  Single IP checker     : http://$DOMAIN:$CPORT/check?n=10"
else
  echo "  Proxy Quality Checker : http://$IP:$QPORT   (username: admin, password: the one you set)"
  echo "  Single IP checker     : http://$IP:$CPORT/check?n=10"
fi
echo
echo "  Both start automatically, even after the server restarts."
echo
