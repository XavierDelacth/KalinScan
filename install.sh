#!/bin/bash
# KaliScan v2 — Instalador
set -e
GREEN='\033[0;32m'; BLUE='\033[0;34m'; RED='\033[0;31m'; BOLD='\033[1m'; NC='\033[0m'

echo -e "${BOLD}${BLUE}"
echo "  ╔═══════════════════════════════════╗"
echo "  ║   KaliScan v2 — Instalador        ║"
echo "  ╚═══════════════════════════════════╝${NC}"

[ "$EUID" -ne 0 ] && echo -e "${RED}  ERRO: Execute com sudo${NC}" && exit 1

echo -e "\n${BLUE}[1/4]${NC} Nmap..."
command -v nmap &>/dev/null || apt-get install -y nmap -q
echo -e "  ${GREEN}✓${NC} Nmap $(nmap --version | head -1 | awk '{print $3}')"

echo -e "${BLUE}[2/4]${NC} Python..."
command -v python3 &>/dev/null || apt-get install -y python3 python3-pip -q
echo -e "  ${GREEN}✓${NC} $(python3 --version)"

echo -e "${BLUE}[3/4]${NC} Flask..."
pip3 install flask --quiet --break-system-packages 2>/dev/null || pip3 install flask --quiet
echo -e "  ${GREEN}✓${NC} Flask instalado"

echo -e "${BLUE}[4/4]${NC} Atalho..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cat > /usr/local/bin/kaliscan << EOF
#!/bin/bash
cd "$SCRIPT_DIR"
echo "  Iniciando KaliScan v2..."
xdg-open http://127.0.0.1:5000 2>/dev/null &
sleep 1
sudo python3 "$SCRIPT_DIR/app.py"
EOF
chmod +x /usr/local/bin/kaliscan
echo -e "  ${GREEN}✓${NC} Comando 'kaliscan' criado"

echo ""
echo -e "  ${GREEN}${BOLD}✓ Instalação concluída!${NC}"
echo ""
echo -e "  Iniciar:  ${BLUE}sudo python3 app.py${NC}"
echo "  Browser:  http://127.0.0.1:5000"
echo "  Ou:       kaliscan"
echo ""
echo -e "  ${RED}AVISO: Execute apenas em ambientes autorizados!${NC}"
