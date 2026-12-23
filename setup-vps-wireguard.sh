#!/usr/bin/env bash
set -euo pipefail

# Setup WireGuard minimaliste sur VPS Ubuntu/Debian pour Splinter Cell: Chaos Theory Co-op
# Cree un reseau prive 10.8.0.0/24 entre 2 PC (10.8.0.2 et 10.8.0.3) sans router Internet par le VPS.

if [ "$(id -u)" -ne 0 ]; then
  echo "Execute ce script en root (sudo bash $0)."
  exit 1
fi

WG_PORT="${WG_PORT:-51820}"
OUT_DIR="/root/scct-wireguard"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

echo "[1/5] Installation de wireguard..."
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard iproute2 curl iptables >/dev/null

echo "[2/5] Detection de l'IP publique du VPS..."
VPS_IP="${VPS_IP:-$(curl -4 -sS --max-time 5 https://ifconfig.me || hostname -I | awk '{print $1}')}"
if ! [[ "$VPS_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "IP publique invalide ou introuvable ('$VPS_IP'). Relance avec: VPS_IP=x.x.x.x bash $0"
  exit 1
fi
IFS='.' read -r o1 o2 o3 o4 <<<"$VPS_IP"
for o in "$o1" "$o2" "$o3" "$o4"; do
  if ! [[ "$o" =~ ^(0|[1-9][0-9]*)$ ]] || [ "$o" -gt 255 ]; then
    echo "Octet IPv4 invalide dans '$VPS_IP'."
    exit 1
  fi
done
if [[ "$VPS_IP" =~ ^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.) ]]; then
  echo "IP detectee privee/locale ('$VPS_IP'). Relance avec ton IP publique: VPS_IP=x.x.x.x bash $0"
  exit 1
fi
if ! [[ "$WG_PORT" =~ ^[0-9]+$ ]] || [ "$WG_PORT" -lt 1 ] || [ "$WG_PORT" -gt 65535 ]; then
  echo "Port UDP invalide ('$WG_PORT')."
  exit 1
fi
if ip route show 10.8.0.0/24 2>/dev/null | grep -Evq 'dev wg0([[:space:]]|$)'; then
  echo "Attention : une route 10.8.0.0/24 existe deja hors wg0. Verifie 'ip route' avant d'ecraser."
  exit 1
fi
echo "    IP VPS: $VPS_IP (port UDP $WG_PORT)"

echo "[3/5] Generation des cles..."
umask 077
SRV_PRIV=$(wg genkey)
SRV_PUB=$(echo "$SRV_PRIV" | wg pubkey)

P1_PRIV=$(wg genkey)
P1_PUB=$(echo "$P1_PRIV" | wg pubkey)

P2_PRIV=$(wg genkey)
P2_PUB=$(echo "$P2_PRIV" | wg pubkey)

echo "[4/5] Persistance ip_forward et ecriture de /etc/wireguard/wg0.conf..."
cat >/etc/sysctl.d/99-scct-wg.conf <<'EOF'
net.ipv4.ip_forward = 1
EOF
sysctl -p /etc/sysctl.d/99-scct-wg.conf >/dev/null

TS="$(date +%Y%m%d%H%M%S)"
if [ -f /etc/wireguard/wg0.conf ]; then
  cp -f /etc/wireguard/wg0.conf "/etc/wireguard/wg0.conf.bak.${TS}"
  echo "    Sauvegarde de l'ancien wg0.conf creee."
fi
for f in pc-enzo.conf pc-ami.conf; do
  if [ -f "${OUT_DIR}/${f}" ]; then
    cp -f "${OUT_DIR}/${f}" "${OUT_DIR}/${f}.bak.${TS}"
    echo "    Sauvegarde de l'ancien ${f} creee."
  fi
done

cat >/etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.8.0.1/24
ListenPort = ${WG_PORT}
MTU = 1380
PrivateKey = ${SRV_PRIV}
PostUp = iptables -I FORWARD 1 -i wg0 -o wg0 -j ACCEPT
PostDown = iptables -D FORWARD -i wg0 -o wg0 -j ACCEPT 2>/dev/null || true

# PC 1 (Enzo)
[Peer]
PublicKey = ${P1_PUB}
AllowedIPs = 10.8.0.2/32

# PC 2 (Ami)
[Peer]
PublicKey = ${P2_PUB}
AllowedIPs = 10.8.0.3/32
EOF
chmod 600 /etc/wireguard/wg0.conf

cat >"${OUT_DIR}/pc-enzo.conf" <<EOF
[Interface]
PrivateKey = ${P1_PRIV}
Address = 10.8.0.2/24
MTU = 1380

[Peer]
PublicKey = ${SRV_PUB}
Endpoint = ${VPS_IP}:${WG_PORT}
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 15
EOF

cat >"${OUT_DIR}/pc-ami.conf" <<EOF
[Interface]
PrivateKey = ${P2_PRIV}
Address = 10.8.0.3/24
MTU = 1380

[Peer]
PublicKey = ${SRV_PUB}
Endpoint = ${VPS_IP}:${WG_PORT}
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 15
EOF

# Autoriser le port UDP dans UFW si actif (independant de la locale)
if command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status | grep -q "Status: active"; then
  ufw allow "${WG_PORT}/udp" >/dev/null
  ufw route allow in on wg0 out on wg0 >/dev/null || true
fi

echo "[5/5] Demarrage de wg-quick@wg0..."
systemctl enable wg-quick@wg0
systemctl restart wg-quick@wg0

echo ""
echo "=== TERMINE ==="
echo "Enzo : ${OUT_DIR}/pc-enzo.conf  -> IP VPN 10.8.0.2 (IP de ton ami: 10.8.0.3)"
echo "Ami  : ${OUT_DIR}/pc-ami.conf   -> IP VPN 10.8.0.3 (IP d'Enzo:    10.8.0.2)"
echo ""
echo "Verifie que 10.8.0.0/24 ne chevauche pas ton LAN local et autorise UDP ${WG_PORT} sur le pare-feu cloud."
echo "Transfere les fichiers .conf par un canal securise (ils contiennent les cles privees)."
