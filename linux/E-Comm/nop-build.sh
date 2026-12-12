#!/usr/bin/env bash
# nop-build.sh - install nopCommerce from scratch on Linux (Debian/Ubuntu or RHEL/Rocky/Alma/Fedora)
#
# Sets up: ASP.NET Core runtime, nopCommerce, service user, systemd unit, nginx reverse proxy
# (HTTP + self-signed HTTPS), host firewall/SELinux, and optionally a local database.
#
#   sudo ./nop-build.sh                          # app + nginx; enter your DB in the web install wizard
#   sudo DB=mysql ./nop-build.sh                 # also install a local MySQL/MariaDB and create a DB + user
#   sudo DB=postgres ./nop-build.sh              # same, with PostgreSQL
#   sudo NOP_ZIP=/root/nop.zip ./nop-build.sh    # use a zip you already have (no download)
#
# Tunables (env vars):
NOP_VER=${NOP_VER:-4.90.8}            # nopCommerce release
DOTNET_CH=${DOTNET_CH:-9.0}           # ASP.NET Core channel nopCommerce 4.80+/4.90 needs (4.70 = 8.0)
NOP_DIR=${NOP_DIR:-/var/www/nopCommerce}
NOP_SVC=${NOP_SVC:-nopCommerce}
NOP_USER=${NOP_USER:-nop}
APP_PORT=${APP_PORT:-5000}
SERVER_NAME=${SERVER_NAME:-_}         # nginx server_name; "_" = any
DB=${DB:-none}                        # none | mysql | postgres
DB_NAME=${DB_NAME:-nopcommerce}
DB_USER=${DB_USER:-nopuser}
DB_PASS=${DB_PASS:-}                  # random if empty
NOP_ZIP=${NOP_ZIP:-}

set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; B=$'\e[1m'; N=$'\e[0m'
step() { echo; echo "${B}==> $*${N}"; }
ok()   { echo "${G}  ok${N} $*"; }
warn() { echo "${Y}  !!${N} $*"; }
die()  { echo "${R}FATAL:${N} $*"; exit 1; }
trap 'echo "${R}Failed at line $LINENO: $BASH_COMMAND${N}"' ERR

[[ $EUID -eq 0 ]] || die "run as root"
LOG=/root/nop-build.$(date +%Y%m%d-%H%M%S).log
exec > >(tee -a "$LOG") 2>&1
echo "nopCommerce $NOP_VER  ->  $NOP_DIR  (service $NOP_SVC, user $NOP_USER, port $APP_PORT, db $DB)"
echo "log: $LOG"

# ---------- distro ----------
if command -v apt-get >/dev/null; then
  PM=apt; export DEBIAN_FRONTEND=noninteractive
  pkg() { apt-get install -y -q "$@"; }
  apt-get update -q
elif command -v dnf >/dev/null || command -v yum >/dev/null; then
  PM=dnf; command -v dnf >/dev/null || PM=yum
  pkg() { $PM install -y -q "$@"; }
else
  die "unsupported distro (need apt or dnf/yum)"
fi
ok "package manager: $PM"

# ---------- 1. prerequisites ----------
step "1. Prerequisites"
if [[ $PM == apt ]]; then
  pkg curl unzip ca-certificates nginx openssl tar gzip fontconfig libgdiplus libicu-dev 2>/dev/null \
    || pkg curl unzip ca-certificates nginx openssl tar gzip fontconfig libicu-dev
else
  pkg curl unzip ca-certificates nginx openssl tar gzip fontconfig libicu policycoreutils-python-utils 2>/dev/null \
    || pkg curl unzip ca-certificates nginx openssl tar gzip fontconfig libicu
fi
ok "packages installed"

# ---------- 2. .NET runtime ----------
step "2. ASP.NET Core runtime $DOTNET_CH"
if command -v dotnet >/dev/null && dotnet --list-runtimes 2>/dev/null | grep -q "Microsoft.AspNetCore.App $DOTNET_CH"; then
  ok "already installed: $(dotnet --list-runtimes | grep AspNetCore | tail -1)"
else
  # Microsoft's installer works on every distro and doesn't depend on which repos carry 9.0
  if curl -fsSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh \
     && bash /tmp/dotnet-install.sh --channel "$DOTNET_CH" --runtime aspnetcore --install-dir /usr/share/dotnet; then
    ln -sf /usr/share/dotnet/dotnet /usr/bin/dotnet
  else
    warn "Microsoft installer failed; trying the distro package"
    pkg "aspnetcore-runtime-$DOTNET_CH" || die "no .NET $DOTNET_CH runtime available; copy one over or open dot.net/builds.dotnet.microsoft.com"
  fi
  rm -f /tmp/dotnet-install.sh
  dotnet --list-runtimes | grep -q "Microsoft.AspNetCore.App $DOTNET_CH" || die ".NET runtime install failed"
  ok "$(dotnet --list-runtimes | grep AspNetCore | tail -1)"
fi
DOTNET_BIN=$(readlink -f "$(command -v dotnet)")

# ---------- 3. service user ----------
step "3. Service user"
if id "$NOP_USER" >/dev/null 2>&1; then
  ok "$NOP_USER exists"
else
  useradd --system --no-create-home --home-dir "$NOP_DIR" --shell /usr/sbin/nologin "$NOP_USER"
  ok "created $NOP_USER"
fi

# ---------- 4. nopCommerce files ----------
step "4. nopCommerce $NOP_VER files"
if [[ -e $NOP_DIR && -n $(ls -A "$NOP_DIR" 2>/dev/null) ]]; then
  BK=/root/nop-old.$(date +%s).tgz
  chattr -R -i "$NOP_DIR" 2>/dev/null || true
  tar czf "$BK" -C "$(dirname "$NOP_DIR")" "$(basename "$NOP_DIR")" && warn "existing $NOP_DIR backed up to $BK"
  # keep a previous config so the wizard isn't needed again (comment these out for a clean slate)
  [[ -f $NOP_DIR/App_Data/appsettings.json ]] && cp -a "$NOP_DIR/App_Data/appsettings.json" /root/nop-appsettings.prev.json
  [[ -f $NOP_DIR/App_Data/dataSettings.json ]] && cp -a "$NOP_DIR/App_Data/dataSettings.json" /root/nop-dataSettings.prev.json
  rm -rf "$NOP_DIR"
fi
mkdir -p "$NOP_DIR"

if [[ -z $NOP_ZIP ]]; then
  NOP_ZIP=/root/nopCommerce_${NOP_VER}_NoSource_linux_x64.zip
  URL="https://github.com/nopSolutions/nopCommerce/releases/download/release-${NOP_VER}/nopCommerce_${NOP_VER}_NoSource_linux_x64.zip"
  [[ -s $NOP_ZIP ]] || curl -fL --retry 3 -o "$NOP_ZIP" "$URL" || die "download failed: $URL  (copy the zip over and set NOP_ZIP=)"
fi
unzip -q -o "$NOP_ZIP" -d "$NOP_DIR"
# some zips wrap everything in one folder; flatten it
if [[ ! -f $NOP_DIR/Nop.Web.dll ]]; then
  inner=$(find "$NOP_DIR" -maxdepth 3 -name Nop.Web.dll -printf '%h\n' | head -1)
  [[ -n $inner ]] || die "Nop.Web.dll not found in zip"
  shopt -s dotglob; mv "$inner"/* "$NOP_DIR"/; shopt -u dotglob
fi
mkdir -p "$NOP_DIR"/{bin,logs,App_Data/Logs}
[[ -f /root/nop-appsettings.prev.json ]] && cp -a /root/nop-appsettings.prev.json "$NOP_DIR/App_Data/appsettings.json" && warn "restored previous appsettings.json (skips the wizard)"
[[ -f /root/nop-dataSettings.prev.json ]] && cp -a /root/nop-dataSettings.prev.json "$NOP_DIR/App_Data/dataSettings.json"
chown -R "$NOP_USER": "$NOP_DIR"
find "$NOP_DIR" -type d -exec chmod 750 {} +
find "$NOP_DIR" -type f -exec chmod 640 {} +
chmod 770 "$NOP_DIR"/{App_Data,bin,logs,wwwroot,Plugins} 2>/dev/null || true
[[ -f $NOP_DIR/Nop.Web ]] && chmod 750 "$NOP_DIR/Nop.Web"
# nginx serves nothing from disk, everything is proxied, so it needs no access to the folder
ok "files in $NOP_DIR"

# ---------- 5. database (optional) ----------
step "5. Database ($DB)"
[[ -n $DB_PASS ]] || DB_PASS=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 20)
case $DB in
  none)
    ok "skipped; enter your existing DB server in the install wizard" ;;
  mysql)
    if [[ $PM == apt ]]; then pkg mysql-server 2>/dev/null || pkg mariadb-server; else pkg mysql-server 2>/dev/null || pkg mariadb-server; fi
    for s in mysql mysqld mariadb; do systemctl enable --now "$s" 2>/dev/null && break; done
    mysql -uroot <<SQL
CREATE DATABASE IF NOT EXISTS \`$DB_NAME\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
ALTER USER '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_USER'@'localhost';
FLUSH PRIVILEGES;
SQL
    CONN="Server=localhost;Port=3306;Database=$DB_NAME;Uid=$DB_USER;Pwd=$DB_PASS;"
    ok "MySQL db '$DB_NAME', user '$DB_USER'" ;;
  postgres)
    if [[ $PM == apt ]]; then pkg postgresql; else pkg postgresql-server; postgresql-setup --initdb 2>/dev/null || true; fi
    systemctl enable --now postgresql
    sudo -u postgres psql -v ON_ERROR_STOP=1 <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='$DB_USER') THEN CREATE ROLE $DB_USER LOGIN; END IF;
END \$\$;
ALTER ROLE $DB_USER WITH PASSWORD '$DB_PASS';
SQL
    sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname='$DB_NAME'" | grep -q 1 \
      || sudo -u postgres createdb -O "$DB_USER" -E UTF8 "$DB_NAME"
    # RHEL defaults to ident auth on localhost; nopCommerce needs password auth
    HBA=$(sudo -u postgres psql -tAc 'SHOW hba_file')
    sed -i -E 's/^(host\s+all\s+all\s+(127\.0\.0\.1\/32|::1\/128)\s+)ident/\1scram-sha-256/' "$HBA"
    systemctl reload postgresql
    CONN="Host=localhost;Port=5432;Database=$DB_NAME;Username=$DB_USER;Password=$DB_PASS;"
    ok "PostgreSQL db '$DB_NAME', user '$DB_USER'" ;;
  *) die "DB must be none, mysql or postgres" ;;
esac
if [[ $DB != none ]]; then
  umask 077
  printf 'db=%s\nname=%s\nuser=%s\npass=%s\nconnection_string=%s\n' "$DB" "$DB_NAME" "$DB_USER" "$DB_PASS" "$CONN" > /root/nop-db-credentials.txt
  ok "credentials saved to /root/nop-db-credentials.txt (root only)"
fi

# ---------- 6. systemd ----------
step "6. systemd service $NOP_SVC"
cat > /etc/systemd/system/$NOP_SVC.service <<EOF
[Unit]
Description=nopCommerce $NOP_VER
After=network-online.target mysql.service mysqld.service mariadb.service postgresql.service
Wants=network-online.target

[Service]
WorkingDirectory=$NOP_DIR
ExecStart=$DOTNET_BIN $NOP_DIR/Nop.Web.dll
Restart=always
RestartSec=10
KillSignal=SIGINT
SyslogIdentifier=$NOP_SVC
User=$NOP_USER
Group=$NOP_USER
Environment=ASPNETCORE_ENVIRONMENT=Production
Environment=ASPNETCORE_URLS=http://127.0.0.1:$APP_PORT
Environment=DOTNET_PRINT_TELEMETRY_MESSAGE=false
Environment=DOTNET_CLI_TELEMETRY_OPTOUT=1
# hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=$NOP_DIR

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl unmask "$NOP_SVC" >/dev/null 2>&1 || true
systemctl enable --now "$NOP_SVC"
ok "service enabled and started"

# ---------- 7. nginx ----------
step "7. nginx reverse proxy (80 + self-signed 443)"
mkdir -p /etc/nginx/ssl
if [[ ! -f /etc/nginx/ssl/nop.crt ]]; then
  openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
    -keyout /etc/nginx/ssl/nop.key -out /etc/nginx/ssl/nop.crt \
    -subj "/CN=$(hostname -f 2>/dev/null || hostname)" >/dev/null 2>&1
  chmod 600 /etc/nginx/ssl/nop.key
fi
cat > /etc/nginx/conf.d/nopcommerce.conf <<EOF
map \$http_connection \$connection_upgrade { "~*Upgrade" \$http_connection; default keep-alive; }

upstream nopcommerce { server 127.0.0.1:$APP_PORT; keepalive 16; }

server {
    listen 80 default_server;
    listen [::]:80 default_server;
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name $SERVER_NAME;

    ssl_certificate     /etc/nginx/ssl/nop.crt;
    ssl_certificate_key /etc/nginx/ssl/nop.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    client_max_body_size 50m;
    server_tokens off;

    location / {
        proxy_pass         http://nopcommerce;
        proxy_http_version 1.1;
        proxy_set_header   Upgrade \$http_upgrade;
        proxy_set_header   Connection \$connection_upgrade;
        proxy_set_header   Host \$host;
        proxy_set_header   X-Real-IP \$remote_addr;
        proxy_set_header   X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto \$scheme;
        proxy_cache_bypass \$http_upgrade;
        proxy_read_timeout 300s;
        proxy_buffer_size  128k;
        proxy_buffers      4 256k;
    }
}
EOF
# remove distro default sites that would also claim default_server on :80
rm -f /etc/nginx/sites-enabled/default
if grep -qE 'listen\s+80\s+default_server' /etc/nginx/nginx.conf 2>/dev/null; then
  cp -a /etc/nginx/nginx.conf /etc/nginx/nginx.conf.bak.$(date +%s)
  sed -i -E 's/(listen\s+(\[::\]:)?80)\s+default_server/\1/' /etc/nginx/nginx.conf
fi
nginx -t
systemctl enable nginx >/dev/null 2>&1
systemctl restart nginx
ok "nginx proxying :80/:443 -> 127.0.0.1:$APP_PORT"

# ---------- 8. SELinux + host firewall ----------
step "8. SELinux / firewall"
if command -v getenforce >/dev/null && [[ $(getenforce) != Disabled ]]; then
  setsebool -P httpd_can_network_connect 1 && ok "SELinux: nginx may proxy to the app"
fi
if command -v ufw >/dev/null && ufw status | grep -q active; then
  ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; ok "ufw: 80/443 open"
elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd -q --permanent --add-service=http --add-service=https && firewall-cmd -q --reload && ok "firewalld: http/https open"
elif command -v nft >/dev/null && nft list ruleset 2>/dev/null | grep -q 'policy drop'; then
  nft list chain inet filter input >/dev/null 2>&1 && nft insert rule inet filter input tcp dport '{80,443}' accept && ok "nftables: 80/443 open"
  nft list chain inet filter input  >/dev/null 2>&1 && nft insert rule inet filter input  iif lo accept
  nft list chain inet filter output >/dev/null 2>&1 && nft insert rule inet filter output oif lo accept
  warn "nftables default-drop is active; outbound to a remote DB must be allowed too"
else
  ok "no active host firewall"
fi

# ---------- 9. verify ----------
step "9. Verify"
echo -n "  waiting for the app "
code=000
for _ in $(seq 1 45); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 3 "http://127.0.0.1:$APP_PORT/" 2>/dev/null || true)
  [[ $code =~ ^[23] ]] && break; echo -n "."; sleep 2
done; echo
if [[ $code =~ ^[23] ]]; then
  ok "app :$APP_PORT -> $code"
  ok "nginx http  -> $(curl -s  -o /dev/null -w '%{http_code}' -m 10 http://127.0.0.1/)"
  ok "nginx https -> $(curl -sk -o /dev/null -w '%{http_code}' -m 10 https://127.0.0.1/)"
else
  warn "app not answering yet ($code). Recent log:"
  journalctl -u "$NOP_SVC" -n 25 --no-pager
fi

IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "${B}Done.${N}"
if [[ -f $NOP_DIR/App_Data/appsettings.json ]] && grep -qiE '"ConnectionString"\s*:\s*"[^"]+' "$NOP_DIR/App_Data/appsettings.json"; then
  echo "  Existing config was reused; the store should be live at http://$IP/"
else
  echo "  Finish setup in a browser: http://$IP/install"
  if [[ $DB != none ]]; then
    echo "    Database:  $([[ $DB == mysql ]] && echo MySQL || echo PostgreSQL)"
    echo "    Choose 'Enter raw connection string' and paste:"
    echo "    $CONN"
    echo "    (also in /root/nop-db-credentials.txt)"
  else
    echo "    Enter your database server, name, user and password on that page."
  fi
  echo "  Uncheck 'Create database' if the database already exists."
fi
echo "  Service: systemctl status $NOP_SVC   Logs: journalctl -u $NOP_SVC -f"
echo "  Build log: $LOG"
