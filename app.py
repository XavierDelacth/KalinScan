#!/usr/bin/env python3
"""
KaliScan v2 — Network Scanner GUI
Backend Flask completo com todos os scripts Nmap, auto-refresh, mitigações
Uso: sudo python3 app.py
"""

import subprocess, threading, json, re, socket, ipaddress, os, time
from datetime import datetime
from flask import Flask, render_template, request, Response, jsonify
import queue

app = Flask(__name__)

# ── Estado global da aplicação ──────────────────────────────────────────────
state = {
    "hosts": {},          # ip -> host_data
    "last_sweep": None,
    "sweep_running": False,
    "network": "192.168.1.0/24",
    "local_ip": "127.0.0.1"
}
state_lock = threading.Lock()
event_subscribers = []   # SSE subscribers para notificações push

# ── Base de dados de mitigações ─────────────────────────────────────────────
MITIGATIONS = {
    # FTP
    "ftp-vsftpd-backdoor": {
        "title": "vsftpd 2.3.4 Backdoor (CVE-2011-2523)",
        "severity": "CRITICAL",
        "cvss": "10.0",
        "description": "A versão vsftpd 2.3.4 contém uma backdoor maliciosa introduzida no repositório de código-fonte em 2011. Ao enviar \":)\" no campo de utilizador, o servidor abre uma shell na porta 6200/tcp.",
        "fix": [
            "Actualizar imediatamente para vsftpd 3.0.5 ou superior: apt-get install vsftpd",
            "Substituir FTP por SFTP (SSH File Transfer Protocol)",
            "Se FTP for obrigatório, usar FTPS com TLS: ssl_enable=YES em vsftpd.conf",
            "Verificar hash SHA256 dos binários instalados",
            "Bloquear porta 6200 na firewall: iptables -A INPUT -p tcp --dport 6200 -j DROP"
        ],
        "commands": [
            "apt-get remove vsftpd && apt-get install vsftpd",
            "iptables -A INPUT -p tcp --dport 6200 -j DROP",
            "systemctl restart vsftpd"
        ]
    },
    "ftp-anon": {
        "title": "FTP Anonymous Login Permitido",
        "severity": "HIGH",
        "cvss": "7.5",
        "description": "O servidor FTP aceita autenticação anónima, permitindo acesso ao sistema de ficheiros sem credenciais.",
        "fix": [
            "Desactivar login anónimo: editar /etc/vsftpd.conf",
            "Definir anonymous_enable=NO",
            "Reiniciar o serviço: systemctl restart vsftpd",
            "Rever permissões dos directórios FTP"
        ],
        "commands": [
            "sed -i 's/anonymous_enable=YES/anonymous_enable=NO/' /etc/vsftpd.conf",
            "systemctl restart vsftpd",
            "nmap --script ftp-anon -p 21 TARGET  # verificar após correção"
        ]
    },
    # TELNET
    "telnet": {
        "title": "Serviço Telnet Activo (Sem Encriptação)",
        "severity": "HIGH",
        "cvss": "8.1",
        "description": "Telnet transmite credenciais e dados em texto claro. Susceptível a sniffing com Wireshark e ataques Man-in-the-Middle.",
        "fix": [
            "Desactivar e remover Telnet completamente",
            "Migrar para SSH com autenticação por chaves",
            "Gerar par de chaves Ed25519: ssh-keygen -t ed25519",
            "Desactivar autenticação por password no SSH: PasswordAuthentication no"
        ],
        "commands": [
            "systemctl disable telnet && systemctl stop telnet",
            "apt-get remove telnetd",
            "ssh-keygen -t ed25519 -C 'admin@server'",
            "echo 'PasswordAuthentication no' >> /etc/ssh/sshd_config",
            "systemctl restart sshd"
        ]
    },
    # SSH
    "ssh-old": {
        "title": "OpenSSH Versão Desactualizada",
        "severity": "MEDIUM",
        "cvss": "5.3",
        "description": "Versão antiga do OpenSSH com suporte a algoritmos criptográficos fracos (DES, RC4, MD5) e múltiplas vulnerabilidades CVE documentadas.",
        "fix": [
            "Actualizar OpenSSH: apt-get install openssh-server",
            "Desactivar algoritmos fracos em /etc/ssh/sshd_config",
            "Usar apenas Ed25519 ou RSA-4096 para chaves",
            "Desactivar root login: PermitRootLogin no",
            "Alterar porta padrão 22 para reduzir ataques automatizados"
        ],
        "commands": [
            "apt-get update && apt-get install openssh-server",
            "echo 'PermitRootLogin no' >> /etc/ssh/sshd_config",
            "echo 'Protocol 2' >> /etc/ssh/sshd_config",
            "systemctl restart sshd"
        ]
    },
    # HTTP/APACHE
    "http-old-apache": {
        "title": "Apache HTTP Server Versão Desactualizada",
        "severity": "HIGH",
        "cvss": "7.5",
        "description": "Apache 2.2.x chegou ao fim de vida em 2017. Múltiplos CVEs críticos sem patches disponíveis. Método TRACE activo permite Cross-Site Tracing (XST).",
        "fix": [
            "Actualizar para Apache 2.4.x: apt-get install apache2",
            "Desactivar método TRACE: TraceEnable Off em httpd.conf",
            "Ocultar versão do servidor: ServerTokens Prod, ServerSignature Off",
            "Configurar headers de segurança: X-Frame-Options, CSP, HSTS",
            "Remover módulos desnecessários"
        ],
        "commands": [
            "apt-get install apache2",
            "echo 'TraceEnable Off' >> /etc/apache2/apache2.conf",
            "echo 'ServerTokens Prod' >> /etc/apache2/apache2.conf",
            "echo 'ServerSignature Off' >> /etc/apache2/apache2.conf",
            "a2enmod headers && systemctl restart apache2"
        ]
    },
    "http-phpmyadmin": {
        "title": "phpMyAdmin Exposto Publicamente",
        "severity": "HIGH",
        "cvss": "8.8",
        "description": "phpMyAdmin acessível sem restrição de IP. Permite acesso à administração da base de dados por qualquer utilizador da rede.",
        "fix": [
            "Restringir acesso por IP no Apache/Nginx",
            "Mover phpMyAdmin para URL não óbvio",
            "Activar autenticação de dois factores",
            "Remover phpMyAdmin de servidores de produção",
            "Usar túnel SSH para acesso remoto"
        ],
        "commands": [
            "# Adicionar ao config do Apache:",
            "<Directory /usr/share/phpmyadmin>",
            "  Require ip 192.168.1.100",
            "</Directory>",
            "systemctl restart apache2"
        ]
    },
    # SMB
    "smb-vuln-ms17-010": {
        "title": "EternalBlue (MS17-010) — CVE-2017-0144",
        "severity": "CRITICAL",
        "cvss": "9.8",
        "description": "Vulnerabilidade crítica no protocolo SMBv1 usada pelo ransomware WannaCry. Permite execução remota de código sem autenticação.",
        "fix": [
            "Aplicar patch MS17-010 imediatamente",
            "Desactivar SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false",
            "Bloquear portas 445 e 139 externamente",
            "Actualizar sistema operativo"
        ],
        "commands": [
            "# Windows PowerShell:",
            "Set-SmbServerConfiguration -EnableSMB1Protocol $false",
            "# Linux - bloquear na firewall:",
            "iptables -A INPUT -p tcp --dport 445 -j DROP",
            "iptables -A INPUT -p tcp --dport 139 -j DROP"
        ]
    },
    "smb-vuln-ms08-067": {
        "title": "MS08-067 — CVE-2008-4250",
        "severity": "CRITICAL",
        "cvss": "10.0",
        "description": "Vulnerabilidade crítica no serviço Server do Windows usada pelo worm Conficker. Execução remota de código como SYSTEM.",
        "fix": [
            "Aplicar patch MS08-067 urgentemente",
            "Actualizar sistema operativo Windows",
            "Bloquear portas SMB na firewall de perímetro",
            "Isolar sistema da rede até ser corrigido"
        ],
        "commands": [
            "# Windows Update — aplicar KB958644",
            "# Ou bloquear na firewall:",
            "netsh advfirewall firewall add rule name='Block SMB' dir=in action=block protocol=TCP localport=445"
        ]
    },
    # MySQL
    "mysql-empty-password": {
        "title": "MySQL com Password Root Vazia",
        "severity": "HIGH",
        "cvss": "9.8",
        "description": "Servidor MySQL com utilizador root sem password. Acesso total à base de dados por qualquer utilizador da rede.",
        "fix": [
            "Definir password forte para root: mysqladmin -u root password 'PASSWORD'",
            "Restringir bind-address a localhost: bind-address = 127.0.0.1",
            "Remover utilizadores anónimos: DELETE FROM mysql.user WHERE User=''",
            "Executar mysql_secure_installation",
            "Criar utilizadores com privilégios mínimos por aplicação"
        ],
        "commands": [
            "mysql_secure_installation",
            "mysql -u root -e \"UPDATE mysql.user SET Password=PASSWORD('StrongPass!') WHERE User='root';\"",
            "mysql -u root -e \"DELETE FROM mysql.user WHERE User='';\"",
            "echo 'bind-address = 127.0.0.1' >> /etc/mysql/mysql.conf.d/mysqld.cnf",
            "systemctl restart mysql"
        ]
    },
    # Genérico
    "open-port-generic": {
        "title": "Porta Desnecessária Exposta",
        "severity": "LOW",
        "cvss": "3.1",
        "description": "Cada porta aberta desnecessária aumenta a superfície de ataque. Serviços não utilizados devem ser desactivados.",
        "fix": [
            "Identificar e desactivar serviços não necessários",
            "Implementar política de firewall de negação por defeito",
            "Usar iptables ou ufw para bloquear portas não usadas",
            "Rever periodicamente serviços activos"
        ],
        "commands": [
            "ss -tulnp  # listar serviços activos",
            "systemctl disable SERVICO",
            "ufw deny PORT/tcp"
        ]
    }
}

# Mapeamento porta/serviço -> mitigação
PORT_MITIGATION_MAP = {
    21: ["ftp-vsftpd-backdoor", "ftp-anon"],
    22: ["ssh-old"],
    23: ["telnet"],
    80: ["http-old-apache", "http-phpmyadmin"],
    139: ["smb-vuln-ms08-067", "smb-vuln-ms17-010"],
    445: ["smb-vuln-ms08-067", "smb-vuln-ms17-010"],
    3306: ["mysql-empty-password"],
    5432: ["open-port-generic"],
    8180: ["http-old-apache"]
}

# ── Todos os scans a executar (em ordem) ────────────────────────────────────
SCAN_SEQUENCE = [
    {
        "id": "ping_sweep",
        "name": "Ping Sweep",
        "desc": "Descoberta de hosts activos",
        "cmd_template": "nmap -sn {network}",
        "target": "network"
    },
    {
        "id": "tcp_connect",
        "name": "TCP Connect Scan",
        "desc": "Top 1000 portas TCP",
        "cmd_template": "nmap -sT {target}",
        "target": "host"
    },
    {
        "id": "version_os",
        "name": "Versões + OS",
        "desc": "Detecção de versões e sistema operativo",
        "cmd_template": "nmap -sV -O -v {target}",
        "target": "host"
    },
    {
        "id": "default_scripts",
        "name": "Scripts Padrão",
        "desc": "Nmap -sC default scripts",
        "cmd_template": "nmap -sC -sV {target}",
        "target": "host"
    },
    {
        "id": "ftp_backdoor",
        "name": "FTP Backdoor (CVE-2011-2523)",
        "desc": "Verificar vsftpd backdoor",
        "cmd_template": "nmap --script=ftp-vsftpd-backdoor,ftp-anon -p 21 {target}",
        "target": "host",
        "only_if_port": 21
    },
    {
        "id": "smb_enum",
        "name": "SMB Enumeração",
        "desc": "Utilizadores e vulnerabilidades SMB",
        "cmd_template": "nmap --script smb-enum-users,smb-enum-shares,smb-vuln-ms08-067,smb-vuln-ms17-010 -p 445,139 {target}",
        "target": "host",
        "only_if_port": 445
    },
    {
        "id": "http_scan",
        "name": "HTTP Análise",
        "desc": "Headers, métodos, enumeração web",
        "cmd_template": "nmap --script http-headers,http-methods,http-enum,http-title,http-auth-finder -p 80,443,8080,8180 {target}",
        "target": "host",
        "only_if_port": 80
    },
    {
        "id": "aggressive",
        "name": "Scan Agressivo",
        "desc": "OS + versões + scripts + traceroute",
        "cmd_template": "nmap -A -T4 {target}",
        "target": "host"
    },
    {
        "id": "syn_stealth",
        "name": "SYN Stealth",
        "desc": "Scan stealth portas 1-1024",
        "cmd_template": "nmap -sS -T4 -p 1-1024 {target}",
        "target": "host"
    },
    {
        "id": "full_vuln",
        "name": "Vulnerabilidades Completas",
        "desc": "Todos os scripts NSE de vulnerabilidades",
        "cmd_template": "nmap -sS -sV -O -p- --script vuln,exploit,auth --script-timeout 30s {target}",
        "target": "host"
    }
]

# ── Parser Nmap ──────────────────────────────────────────────────────────────
def parse_nmap_output(raw_output):
    results = {"hosts": [], "raw": raw_output}
    host_blocks = re.split(r"Nmap scan report for ", raw_output)

    for block in host_blocks[1:]:
        lines = block.strip().split("\n")
        host = {
            "address": "", "hostname": "", "status": "up",
            "ports": [], "os": "", "vulnerabilities": [],
            "mac": "", "vendor": "", "scripts_raw": []
        }
        first_line = lines[0].strip()
        ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", first_line)
        if ip_match:
            host["address"] = ip_match.group(1)
        hn_match = re.match(r"^([^\s(]+)", first_line)
        if hn_match and not re.match(r"\d", hn_match.group(1)):
            host["hostname"] = hn_match.group(1)

        current_port = None
        for line in lines[1:]:
            mac_m = re.search(r"MAC Address: ([A-F0-9:]+)\s*\((.+)\)", line)
            if mac_m:
                host["mac"] = mac_m.group(1)
                host["vendor"] = mac_m.group(2)
            if "OS details:" in line:
                host["os"] = line.replace("OS details:", "").strip()

            port_m = re.match(r"(\d+)/(\w+)\s+(open|closed|filtered)\s+(\S+)\s*(.*)", line)
            if port_m:
                current_port = {
                    "port": int(port_m.group(1)),
                    "protocol": port_m.group(2),
                    "state": port_m.group(3),
                    "service": port_m.group(4),
                    "version": port_m.group(5).strip(),
                    "scripts": []
                }
                host["ports"].append(current_port)
            elif line.startswith("|") and current_port:
                sl = re.sub(r"^\|[_\s]*", "", line).strip()
                if sl:
                    current_port["scripts"].append(sl)
                    host["scripts_raw"].append(sl)
                    is_vuln = any(k in line.upper() for k in
                                  ["VULNERABLE","CVE-","EXPLOITABLE","BACKDOOR","WEAK","INJECTION"])
                    if is_vuln:
                        cve = re.search(r"CVE-\d{4}-\d+", line)
                        host["vulnerabilities"].append({
                            "port": current_port["port"],
                            "service": current_port["service"],
                            "detail": sl,
                            "severity": "CRITICAL" if any(k in line.upper() for k in ["EXPLOIT","BACKDOOR"]) else "HIGH",
                            "cve": cve.group(0) if cve else ""
                        })

        if host["address"]:
            # Enriquecer mitigações com base nas portas abertas
            host["mitigations"] = get_mitigations_for_host(host)
            results["hosts"].append(host)
    return results

def get_mitigations_for_host(host):
    mits = {}
    open_ports = [p["port"] for p in host["ports"] if p["state"] == "open"]

    for port in open_ports:
        if port in PORT_MITIGATION_MAP:
            for mit_key in PORT_MITIGATION_MAP[port]:
                if mit_key in MITIGATIONS:
                    mits[mit_key] = MITIGATIONS[mit_key]

    # Adicionar mitigações baseadas em vulnerabilidades detectadas
    for vuln in host.get("vulnerabilities", []):
        for key, mit in MITIGATIONS.items():
            if key in " ".join(host["scripts_raw"]).lower():
                mits[key] = mit

    return list(mits.values())

# ── Detecção de rede local ───────────────────────────────────────────────────
def get_local_network():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        parts = ip.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24", ip
    except:
        return "192.168.1.0/24", "127.0.0.1"

# ── Executar comando nmap ────────────────────────────────────────────────────
def run_nmap_cmd(cmd_str):
    """Executa um comando nmap e devolve stdout completo"""
    try:
        result = subprocess.run(
            cmd_str.split(),
            capture_output=True, text=True, timeout=300
        )
        return result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT: scan demorou mais de 5 minutos"
    except FileNotFoundError:
        return "ERROR: nmap não encontrado"
    except Exception as e:
        return f"ERROR: {str(e)}"

# ── Auto-refresh sweep (a cada 5 minutos) ───────────────────────────────────
def broadcast_event(data):
    """Envia evento SSE para todos os subscribers"""
    dead = []
    for q in event_subscribers:
        try:
            q.put_nowait(json.dumps(data))
        except:
            dead.append(q)
    for q in dead:
        event_subscribers.remove(q)

def auto_sweep_worker():
    """Thread que faz ping sweep a cada 5 minutos"""
    while True:
        time.sleep(300)  # 5 minutos
        if not state["sweep_running"]:
            do_quick_sweep()

def do_quick_sweep():
    """Ping sweep rápido para detectar novos/perdidos hosts"""
    network = state["network"]
    raw = run_nmap_cmd(f"nmap -sn {network}")
    new_ips = set(re.findall(r"Nmap scan report for .*?(\d+\.\d+\.\d+\.\d+)", raw))

    with state_lock:
        known_ips = set(state["hosts"].keys())
        appeared = new_ips - known_ips
        disappeared = {ip for ip, h in state["hosts"].items()
                       if h.get("status") == "up"} - new_ips

        for ip in disappeared:
            if ip in state["hosts"]:
                state["hosts"][ip]["status"] = "down"
                state["hosts"][ip]["last_seen"] = datetime.now().isoformat()

        for ip in appeared:
            state["hosts"][ip] = {"address": ip, "status": "up",
                                   "ports": [], "vulnerabilities": [],
                                   "mitigations": [], "os": "", "new": True}

    state["last_sweep"] = datetime.now().isoformat()

    if appeared or disappeared:
        broadcast_event({
            "type": "sweep_update",
            "appeared": list(appeared),
            "disappeared": list(disappeared),
            "timestamp": state["last_sweep"]
        })

# ── Rotas Flask ──────────────────────────────────────────────────────────────
@app.route("/")
def index():
    network, local_ip = get_local_network()
    state["network"] = network
    state["local_ip"] = local_ip
    return render_template("index.html", network=network, local_ip=local_ip)

@app.route("/api/network-info")
def network_info():
    network, local_ip = get_local_network()
    return jsonify({"network": network, "local_ip": local_ip})

@app.route("/api/state")
def get_state():
    return jsonify({
        "hosts": state["hosts"],
        "last_sweep": state["last_sweep"],
        "network": state["network"],
        "local_ip": state["local_ip"]
    })

@app.route("/api/mitigations")
def get_mitigations():
    return jsonify(MITIGATIONS)

@app.route("/api/events")
def sse_events():
    """SSE endpoint para notificações push ao browser"""
    q = queue.Queue()
    event_subscribers.append(q)
    def generate():
        try:
            # Heartbeat inicial
            yield "data: {\"type\":\"connected\"}\n\n"
            while True:
                try:
                    item = q.get(timeout=30)
                    yield f"data: {item}\n\n"
                except queue.Empty:
                    yield "data: {\"type\":\"heartbeat\"}\n\n"
        except GeneratorExit:
            if q in event_subscribers:
                event_subscribers.remove(q)
    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

@app.route("/api/full-scan/stream")
def full_scan_stream():
    """Stream do scan completo (todos os scripts) para um host"""
    target = request.args.get("target", "")
    network = request.args.get("network", state["network"])

    if not target:
        return jsonify({"error": "target obrigatório"}), 400

    q = queue.Queue()

    def run_all_scans():
        all_raw = []
        # Preservar histórico anterior se host já existia
        existing_history = []
        with state_lock:
            if target in state["hosts"]:
                existing_history = state["hosts"][target].get("scan_history", [])

        merged_host = {
            "address": target, "status": "up",
            "ports": [], "os": "", "hostname": "",
            "mac": "", "vendor": "",
            "vulnerabilities": [], "scripts_raw": [],
            "scan_results": {},
            "scan_history": existing_history,
            "last_scanned": datetime.now().isoformat()
        }

        session_ts = datetime.now().isoformat()

        for scan in SCAN_SEQUENCE:
            # Verificar se aplica a este host
            if scan.get("only_if_port"):
                known_ports = [p["port"] for p in merged_host["ports"]]
                if scan["only_if_port"] not in known_ports:
                    continue

            cmd = scan["cmd_template"].replace("{target}", target).replace("{network}", network)
            scan_start_ts = datetime.now().isoformat()

            q.put(json.dumps({
                "type": "scan_start",
                "scan_id": scan["id"],
                "scan_name": scan["name"],
                "cmd": cmd
            }))

            # Executar
            proc = subprocess.Popen(
                cmd.split(),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1
            )
            scan_raw = []
            for line in proc.stdout:
                line = line.rstrip()
                scan_raw.append(line)
                q.put(json.dumps({"type": "line", "scan_id": scan["id"], "data": line}))
            proc.wait()

            raw_text = "\n".join(scan_raw)
            scan_end_ts = datetime.now().isoformat()
            all_raw.append(f"\n{'='*60}\n# {scan['name']}: {cmd}\n{'='*60}\n{raw_text}")
            merged_host["scan_results"][scan["id"]] = raw_text

            # Merge resultados e calcular stats do scan
            parsed = parse_nmap_output(raw_text)
            ports_found = []
            vulns_found = []
            for h in parsed.get("hosts", []):
                if h["address"] == target or not merged_host["os"]:
                    if h["os"]: merged_host["os"] = h["os"]
                    if h["hostname"]: merged_host["hostname"] = h["hostname"]
                    if h["mac"]: merged_host["mac"] = h["mac"]
                    if h["vendor"]: merged_host["vendor"] = h["vendor"]
                    # Merge ports (sem duplicados)
                    existing = {p["port"] for p in merged_host["ports"]}
                    for p in h["ports"]:
                        if p["state"] == "open":
                            ports_found.append(p["port"])
                        if p["port"] not in existing:
                            merged_host["ports"].append(p)
                            existing.add(p["port"])
                        else:
                            for ep in merged_host["ports"]:
                                if ep["port"] == p["port"]:
                                    if p["version"] and not ep["version"]:
                                        ep["version"] = p["version"]
                                    ep["scripts"].extend(p["scripts"])
                    # Merge vulns
                    for v in h.get("vulnerabilities", []):
                        vulns_found.append(v)
                        if not any(ev["detail"] == v["detail"] for ev in merged_host["vulnerabilities"]):
                            merged_host["vulnerabilities"].append(v)
                    merged_host["scripts_raw"].extend(h.get("scripts_raw", []))

            # Registar entrada no histórico de scans
            history_entry = {
                "scan_id": scan["id"],
                "scan_name": scan["name"],
                "cmd": cmd,
                "started_at": scan_start_ts,
                "finished_at": scan_end_ts,
                "session_ts": session_ts,
                "raw": raw_text,
                "stats": {
                    "open_ports_found": list(set(ports_found)),
                    "vulns_found": len(vulns_found),
                    "lines": len(scan_raw),
                    "has_error": any("ERROR" in l.upper() or "TIMEOUT" in l.upper() for l in scan_raw[:5])
                }
            }
            merged_host["scan_history"].append(history_entry)

            q.put(json.dumps({"type": "scan_done", "scan_id": scan["id"]}))

        # Calcular mitigações finais
        merged_host["mitigations"] = get_mitigations_for_host(merged_host)
        merged_host["full_raw"] = "\n".join(all_raw)

        # Guardar no estado global
        with state_lock:
            state["hosts"][target] = merged_host

        broadcast_event({"type": "host_updated", "ip": target})

        q.put(json.dumps({"type": "complete", "host": merged_host}))
        q.put(None)

    threading.Thread(target=run_all_scans, daemon=True).start()

    def generate():
        while True:
            try:
                item = q.get(timeout=600)
                if item is None:
                    yield "data: {\"type\":\"done\"}\n\n"
                    break
                yield f"data: {item}\n\n"
            except queue.Empty:
                yield "data: {\"type\":\"keepalive\"}\n\n"

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

@app.route("/api/sweep/stream")
def sweep_stream():
    """Ping sweep em stream para popular sidebar"""
    network = request.args.get("network", state["network"])
    state["network"] = network
    q = queue.Queue()

    def run():
        cmd = f"nmap -sn {network}"
        q.put(json.dumps({"type": "start", "cmd": cmd}))
        proc = subprocess.Popen(cmd.split(), stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, bufsize=1)
        raw = []
        for line in proc.stdout:
            line = line.rstrip()
            raw.append(line)
            q.put(json.dumps({"type": "line", "data": line}))
            # Detectar host em tempo real
            m = re.search(r"Nmap scan report for (.+)", line)
            if m:
                ip_m = re.search(r"(\d+\.\d+\.\d+\.\d+)", m.group(1))
                if ip_m:
                    ip = ip_m.group(1)
                    with state_lock:
                        if ip not in state["hosts"]:
                            state["hosts"][ip] = {"address": ip, "status": "up",
                                                   "ports": [], "vulnerabilities": [],
                                                   "mitigations": [], "os": "", "new": True,
                                                   "last_scanned": None}
                        else:
                            state["hosts"][ip]["status"] = "up"
                    q.put(json.dumps({"type": "host_found", "ip": ip,
                                      "label": m.group(1)}))

        proc.wait()
        state["last_sweep"] = datetime.now().isoformat()

        # Marcar offline os que não responderam
        found_ips = set(re.findall(r"(\d+\.\d+\.\d+\.\d+)", "\n".join(raw)))
        with state_lock:
            for ip, h in state["hosts"].items():
                if ip not in found_ips:
                    state["hosts"][ip]["status"] = "down"

        q.put(json.dumps({
            "type": "sweep_complete",
            "total": len([h for h in state["hosts"].values() if h.get("status") == "up"])
        }))
        q.put(None)

    threading.Thread(target=run, daemon=True).start()

    def generate():
        while True:
            try:
                item = q.get(timeout=120)
                if item is None:
                    yield "data: {\"type\":\"done\"}\n\n"
                    break
                yield f"data: {item}\n\n"
            except queue.Empty:
                yield "data: {\"type\":\"keepalive\"}\n\n"

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/single-scan/stream")
def single_scan_stream():
    """Stream de um scan individual para um host"""
    target = request.args.get("target", "")
    scan_id = request.args.get("scan_id", "")
    network = request.args.get("network", state["network"])

    if not target or not scan_id:
        return jsonify({"error": "target e scan_id obrigatórios"}), 400

    # Encontrar o scan na sequência
    scan = next((s for s in SCAN_SEQUENCE if s["id"] == scan_id), None)
    if not scan:
        return jsonify({"error": f"scan_id '{scan_id}' desconhecido"}), 400

    q = queue.Queue()

    def run_scan():
        cmd = scan["cmd_template"].replace("{target}", target).replace("{network}", network)
        scan_start_ts = datetime.now().isoformat()

        q.put(json.dumps({
            "type": "scan_start",
            "scan_id": scan["id"],
            "scan_name": scan["name"],
            "cmd": cmd
        }))

        try:
            proc = subprocess.Popen(
                cmd.split(),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1
            )
            scan_raw = []
            for line in proc.stdout:
                line = line.rstrip()
                scan_raw.append(line)
                q.put(json.dumps({"type": "line", "scan_id": scan["id"], "data": line}))
            proc.wait()
        except Exception as ex:
            q.put(json.dumps({"type": "line", "scan_id": scan["id"], "data": f"ERROR: {ex}"}))
            scan_raw = []

        raw_text = "\n".join(scan_raw)
        scan_end_ts = datetime.now().isoformat()

        # Parse e merge no estado global
        parsed = parse_nmap_output(raw_text)
        with state_lock:
            host = state["hosts"].setdefault(target, {
                "address": target, "status": "up",
                "ports": [], "vulnerabilities": [],
                "scripts_raw": [], "mitigations": [],
                "os": "", "hostname": "", "mac": "", "vendor": "",
                "scan_results": {}, "scan_history": [], "last_scanned": None
            })
            host.setdefault("scan_results", {})[scan["id"]] = raw_text
            host.setdefault("scan_history", [])
            host["last_scanned"] = datetime.now().isoformat()
            host["new"] = False

            ports_found = []
            vulns_found = []
            for h in parsed.get("hosts", []):
                if h["os"]: host["os"] = h["os"]
                if h["hostname"]: host["hostname"] = h["hostname"]
                if h["mac"]: host["mac"] = h["mac"]
                if h["vendor"]: host["vendor"] = h["vendor"]
                existing_ports = {p["port"] for p in host["ports"]}
                for p in h["ports"]:
                    if p["state"] == "open":
                        ports_found.append(p["port"])
                    if p["port"] not in existing_ports:
                        host["ports"].append(p)
                        existing_ports.add(p["port"])
                    else:
                        for ep in host["ports"]:
                            if ep["port"] == p["port"]:
                                if p["version"] and not ep.get("version"):
                                    ep["version"] = p["version"]
                                ep.setdefault("scripts", []).extend(p.get("scripts", []))
                for v in h.get("vulnerabilities", []):
                    vulns_found.append(v)
                    if not any(ev["detail"] == v["detail"] for ev in host["vulnerabilities"]):
                        host["vulnerabilities"].append(v)
                host.setdefault("scripts_raw", []).extend(h.get("scripts_raw", []))

            # Registar entrada no histórico
            history_entry = {
                "scan_id": scan["id"],
                "scan_name": scan["name"],
                "cmd": cmd,
                "started_at": scan_start_ts,
                "finished_at": scan_end_ts,
                "session_ts": scan_start_ts,
                "raw": raw_text,
                "stats": {
                    "open_ports_found": list(set(ports_found)),
                    "vulns_found": len(vulns_found),
                    "lines": len(scan_raw),
                    "has_error": any("ERROR" in l.upper() or "TIMEOUT" in l.upper() for l in scan_raw[:5])
                }
            }
            host["scan_history"].append(history_entry)

            host["mitigations"] = get_mitigations_for_host(host)
            # Reconstruct full_raw
            parts = []
            for sid, rtxt in host.get("scan_results", {}).items():
                sobj = next((s for s in SCAN_SEQUENCE if s["id"] == sid), None)
                parts.append(f"\n{'='*60}\n# {sobj['name'] if sobj else sid}\n{'='*60}\n{rtxt}")
            host["full_raw"] = "\n".join(parts)

            final_host = dict(host)

        broadcast_event({"type": "host_updated", "ip": target})
        q.put(json.dumps({"type": "scan_done", "scan_id": scan["id"]}))
        q.put(json.dumps({"type": "complete", "host": final_host}))
        q.put(None)

    threading.Thread(target=run_scan, daemon=True).start()

    def generate():
        while True:
            try:
                item = q.get(timeout=600)
                if item is None:
                    yield "data: {\"type\":\"done\"}\n\n"
                    break
                yield f"data: {item}\n\n"
            except queue.Empty:
                yield "data: {\"type\":\"keepalive\"}\n\n"

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/report/json/<ip>")
def report_json_host(ip):
    """Exportar dados completos de um host como JSON formatado"""
    with state_lock:
        host = state["hosts"].get(ip)
    if not host:
        return jsonify({"error": "Host não encontrado"}), 404
    # Construir JSON limpo e bem estruturado
    export = _build_json_export([host], state["network"], state["local_ip"])
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_ip = ip.replace(".", "_")
    return Response(
        json.dumps(export, ensure_ascii=False, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="kaliscan_{safe_ip}_{ts}.json"'}
    )

@app.route("/api/report/json/all")
def report_json_all():
    """Exportar todos os hosts scaneados como JSON formatado"""
    with state_lock:
        scanned = {ip: h for ip, h in state["hosts"].items() if h.get("last_scanned")}
        network = state["network"]
        local_ip = state["local_ip"]
    if not scanned:
        return jsonify({"error": "Nenhum host foi scaneado ainda"}), 404
    export = _build_json_export(list(scanned.values()), network, local_ip)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return Response(
        json.dumps(export, ensure_ascii=False, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f'attachment; filename="kaliscan_all_{ts}.json"'}
    )

@app.route("/api/report/pdf/<ip>")
def report_pdf_host(ip):
    """Gerar relatório PDF detalhado para um host"""
    with state_lock:
        host = state["hosts"].get(ip)
        network = state["network"]
        local_ip = state["local_ip"]
    if not host:
        return "Host não encontrado", 404
    pdf_bytes = generate_pdf_report([host], network, local_ip)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_ip = ip.replace(".", "_")
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="kaliscan_{safe_ip}_{ts}.pdf"'}
    )

@app.route("/api/report/pdf/all")
def report_pdf_all():
    """Gerar relatório PDF completo de todos os hosts scaneados"""
    with state_lock:
        scanned = [h for h in state["hosts"].values() if h.get("last_scanned")]
        network = state["network"]
        local_ip = state["local_ip"]
    if not scanned:
        return "Nenhum host foi scaneado ainda", 404
    pdf_bytes = generate_pdf_report(scanned, network, local_ip)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="kaliscan_full_{ts}.pdf"'}
    )

# ── JSON Export Builder ──────────────────────────────────────────────────────
def _build_json_export(hosts_list, network, local_ip):
    """Constrói estrutura JSON completa e bem organizada"""
    total_vulns = sum(len(h.get("vulnerabilities", [])) for h in hosts_list)
    total_crits = sum(len([v for v in h.get("vulnerabilities", []) if v.get("severity") == "CRITICAL"]) for h in hosts_list)
    total_ports = sum(len([p for p in h.get("ports", []) if p.get("state") == "open"]) for h in hosts_list)

    return {
        "metadata": {
            "tool": "KaliScan v2",
            "generated_at": datetime.now().isoformat(),
            "network": network,
            "local_ip": local_ip,
            "hosts_scanned": len(hosts_list)
        },
        "summary": {
            "total_hosts": len(hosts_list),
            "total_open_ports": total_ports,
            "total_vulnerabilities": total_vulns,
            "total_critical": total_crits,
            "total_high": sum(len([v for v in h.get("vulnerabilities",[]) if v.get("severity")=="HIGH"]) for h in hosts_list),
            "total_medium": sum(len([v for v in h.get("vulnerabilities",[]) if v.get("severity")=="MEDIUM"]) for h in hosts_list),
            "total_low": sum(len([v for v in h.get("vulnerabilities",[]) if v.get("severity")=="LOW"]) for h in hosts_list),
        },
        "hosts": [_build_json_host(h) for h in hosts_list]
    }

def _build_json_host(h):
    open_ports = [p for p in h.get("ports", []) if p.get("state") == "open"]
    vulns = h.get("vulnerabilities", [])
    return {
        "address": h.get("address"),
        "hostname": h.get("hostname") or None,
        "status": h.get("status", "unknown"),
        "os": h.get("os") or None,
        "mac_address": h.get("mac") or None,
        "vendor": h.get("vendor") or None,
        "last_scanned": h.get("last_scanned"),
        "open_ports": [
            {
                "port": p.get("port"),
                "protocol": p.get("protocol"),
                "state": p.get("state"),
                "service": p.get("service"),
                "version": p.get("version") or None,
                "nse_scripts": p.get("scripts", [])
            }
            for p in open_ports
        ],
        "vulnerabilities": [
            {
                "port": v.get("port"),
                "service": v.get("service"),
                "severity": v.get("severity"),
                "cve": v.get("cve") or None,
                "detail": v.get("detail")
            }
            for v in sorted(vulns, key=lambda x: {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}.get(x.get("severity","HIGH"),4))
        ],
        "mitigations": [
            {
                "title": m.get("title"),
                "severity": m.get("severity"),
                "cvss": m.get("cvss") or None,
                "description": m.get("description"),
                "fix_steps": m.get("fix", []),
                "commands": m.get("commands", [])
            }
            for m in h.get("mitigations", [])
        ],
        "scan_history": [
            {
                "scan_id": e.get("scan_id"),
                "scan_name": e.get("scan_name"),
                "command": e.get("cmd"),
                "started_at": e.get("started_at"),
                "finished_at": e.get("finished_at"),
                "stats": e.get("stats", {}),
                "raw_output": e.get("raw", "")
            }
            for e in h.get("scan_history", [])
        ]
    }

# ── PDF Report Generator ─────────────────────────────────────────────────────
def generate_pdf_report(hosts_list, network, local_ip):
    """Gera PDF detalhado usando reportlab"""
    import io
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm, mm
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                     TableStyle, PageBreak, HRFlowable,
                                     KeepTogether, Preformatted)
    from reportlab.platypus import BaseDocTemplate, Frame, PageTemplate

    buf = io.BytesIO()
    PAGE_W, PAGE_H = A4

    # ── Cores ──
    C_BG       = colors.HexColor("#060a12")
    C_DARK     = colors.HexColor("#0b1120")
    C_SURF     = colors.HexColor("#0e1628")
    C_BORDER   = colors.HexColor("#1e3050")
    C_TXT      = colors.HexColor("#c8d8f0")
    C_TXT2     = colors.HexColor("#6888b0")
    C_ACC      = colors.HexColor("#00c8ff")
    C_GRN      = colors.HexColor("#00e87a")
    C_RED      = colors.HexColor("#ff3e5a")
    C_AMB      = colors.HexColor("#ffb020")
    C_PUR      = colors.HexColor("#a060ff")
    C_WHITE    = colors.white
    C_BLACK    = colors.black

    SEV_COLORS = {
        "CRITICAL": (colors.HexColor("#ff3e5a"), colors.HexColor("#3a0a10")),
        "HIGH":     (colors.HexColor("#ffb020"), colors.HexColor("#2a1e05")),
        "MEDIUM":   (colors.HexColor("#a060ff"), colors.HexColor("#1a1030")),
        "LOW":      (colors.HexColor("#00c8ff"), colors.HexColor("#021520")),
    }

    # ── Estilos ──
    styles = getSampleStyleSheet()

    def sty(name, **kw):
        return ParagraphStyle(name, **kw)

    S = {
        "cover_title": sty("cover_title", fontName="Helvetica-Bold", fontSize=32,
                           textColor=C_WHITE, leading=38, spaceAfter=8),
        "cover_sub":   sty("cover_sub", fontName="Helvetica", fontSize=13,
                           textColor=C_ACC, leading=18, spaceAfter=4),
        "cover_meta":  sty("cover_meta", fontName="Courier", fontSize=10,
                           textColor=C_TXT2, leading=15, spaceAfter=3),
        "sec_title":   sty("sec_title", fontName="Helvetica-Bold", fontSize=14,
                           textColor=C_ACC, leading=20, spaceBefore=16, spaceAfter=8,
                           borderPad=4),
        "host_title":  sty("host_title", fontName="Helvetica-Bold", fontSize=18,
                           textColor=C_WHITE, leading=24, spaceBefore=10, spaceAfter=4),
        "host_meta":   sty("host_meta", fontName="Courier", fontSize=9,
                           textColor=C_TXT2, leading=14, spaceAfter=6),
        "body":        sty("body", fontName="Helvetica", fontSize=10,
                           textColor=C_TXT, leading=15, spaceAfter=4),
        "body2":       sty("body2", fontName="Helvetica", fontSize=9,
                           textColor=C_TXT2, leading=13, spaceAfter=3),
        "label":       sty("label", fontName="Helvetica-Bold", fontSize=8,
                           textColor=C_TXT2, leading=12, spaceAfter=3,
                           spaceBefore=8),
        "mono":        sty("mono", fontName="Courier", fontSize=8,
                           textColor=C_GRN, leading=12, spaceAfter=2),
        "mono_raw":    sty("mono_raw", fontName="Courier", fontSize=7.5,
                           textColor=C_GRN, leading=11, spaceAfter=2,
                           backColor=C_BLACK, leftIndent=8, rightIndent=8,
                           borderPad=6),
        "vuln_title":  sty("vuln_title", fontName="Helvetica-Bold", fontSize=10,
                           textColor=C_TXT, leading=14, spaceAfter=2),
        "mit_title":   sty("mit_title", fontName="Helvetica-Bold", fontSize=10,
                           textColor=C_TXT, leading=14, spaceAfter=2),
        "step":        sty("step", fontName="Helvetica", fontSize=9,
                           textColor=C_TXT2, leading=13, leftIndent=12, spaceAfter=2),
        "cmd":         sty("cmd", fontName="Courier", fontSize=8,
                           textColor=C_GRN, leading=12, leftIndent=8,
                           backColor=colors.HexColor("#000000"), spaceAfter=1),
        "footer":      sty("footer", fontName="Courier", fontSize=7.5,
                           textColor=C_TXT2, leading=10),
        "toc_entry":   sty("toc_entry", fontName="Helvetica", fontSize=9,
                           textColor=C_TXT2, leading=14, leftIndent=8),
    }

    generated = datetime.now().strftime("%d/%m/%Y às %H:%M:%S")
    total_vulns  = sum(len(h.get("vulnerabilities", [])) for h in hosts_list)
    total_crits  = sum(len([v for v in h.get("vulnerabilities",[]) if v.get("severity")=="CRITICAL"]) for h in hosts_list)
    total_high   = sum(len([v for v in h.get("vulnerabilities",[]) if v.get("severity")=="HIGH"]) for h in hosts_list)
    total_ports  = sum(len([p for p in h.get("ports",[]) if p.get("state")=="open"]) for h in hosts_list)
    total_mits   = sum(len(h.get("mitigations",[])) for h in hosts_list)

    story = []

    # ──────────────────────────────────────────
    # CAPA
    # ──────────────────────────────────────────
    story.append(Spacer(1, 2*cm))
    story.append(Paragraph("KALISCAN v2", S["cover_sub"]))
    story.append(Paragraph("Relatório de Segurança de Rede", S["cover_title"]))
    story.append(Spacer(1, 0.4*cm))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACC, spaceAfter=12))
    story.append(Spacer(1, 0.3*cm))

    # Tabela de metadados da capa
    cover_data = [
        ["Rede Analisada",   network or "—"],
        ["IP Local",         local_ip or "—"],
        ["Hosts Scaneados",  str(len(hosts_list))],
        ["Data / Hora",      generated],
    ]
    cover_tbl = Table(cover_data, colWidths=[4*cm, 12*cm])
    cover_tbl.setStyle(TableStyle([
        ("FONTNAME",    (0,0),(-1,-1), "Courier"),
        ("FONTSIZE",    (0,0),(-1,-1), 10),
        ("TEXTCOLOR",   (0,0),(0,-1),  C_TXT2),
        ("TEXTCOLOR",   (1,0),(1,-1),  C_WHITE),
        ("FONTNAME",    (0,0),(0,-1),  "Courier-Bold"),
        ("TOPPADDING",  (0,0),(-1,-1), 5),
        ("BOTTOMPADDING",(0,0),(-1,-1),5),
        ("LINEBELOW",   (0,0),(-1,-1), 0.3, C_BORDER),
    ]))
    story.append(cover_tbl)
    story.append(Spacer(1, 1*cm))

    # Sumário executivo — grid de 5 estatísticas
    stat_data = [[
        f"{len(hosts_list)}\nHOSTS",
        f"{total_ports}\nPORTAS ABERTAS",
        f"{total_crits}\nCRÍTICAS",
        f"{total_high}\nALTAS",
        f"{total_mits}\nMITIGAÇÕES",
    ]]
    stat_colors = [C_GRN, C_ACC, C_RED, C_AMB, C_PUR]
    stat_tbl = Table(stat_data, colWidths=[3.2*cm]*5)
    stat_tbl.setStyle(TableStyle([
        ("FONTNAME",   (0,0),(-1,-1), "Helvetica-Bold"),
        ("FONTSIZE",   (0,0),(-1,-1), 9),
        ("ALIGN",      (0,0),(-1,-1), "CENTER"),
        ("VALIGN",     (0,0),(-1,-1), "MIDDLE"),
        ("TOPPADDING", (0,0),(-1,-1), 10),
        ("BOTTOMPADDING",(0,0),(-1,-1), 10),
        ("BACKGROUND", (0,0),(0,0), colors.HexColor("#001a08")),
        ("BACKGROUND", (1,0),(1,0), colors.HexColor("#001520")),
        ("BACKGROUND", (2,0),(2,0), colors.HexColor("#1a0508")),
        ("BACKGROUND", (3,0),(3,0), colors.HexColor("#1a1005")),
        ("BACKGROUND", (4,0),(4,0), colors.HexColor("#100820")),
        ("TEXTCOLOR",  (0,0),(0,0), C_GRN),
        ("TEXTCOLOR",  (1,0),(1,0), C_ACC),
        ("TEXTCOLOR",  (2,0),(2,0), C_RED),
        ("TEXTCOLOR",  (3,0),(3,0), C_AMB),
        ("TEXTCOLOR",  (4,0),(4,0), C_PUR),
        ("GRID",       (0,0),(-1,-1), 0.5, C_BORDER),
        ("ROUNDEDCORNERS", [4]),
    ]))
    story.append(stat_tbl)
    story.append(Spacer(1, 1*cm))

    # Índice de hosts
    story.append(HRFlowable(width="100%", thickness=0.5, color=C_BORDER, spaceAfter=8))
    story.append(Paragraph("ÍNDICE DE HOSTS", S["label"]))
    for i, h in enumerate(hosts_list):
        hn = h.get("hostname","")
        vulns_h = h.get("vulnerabilities", [])
        crit_h = len([v for v in vulns_h if v.get("severity")=="CRITICAL"])
        high_h = len([v for v in vulns_h if v.get("severity")=="HIGH"])
        ports_h = len([p for p in h.get("ports",[]) if p.get("state")=="open"])
        flags = []
        if crit_h: flags.append(f"CRÍTICO: {crit_h}")
        if high_h: flags.append(f"ALTO: {high_h}")
        flag_str = "  [" + "  ".join(flags) + "]" if flags else "  [SEM VULNS]"
        label = f"{i+1}.  {h.get('address','')}{'  ('+hn+')' if hn else ''}  —  {ports_h} portas abertas{flag_str}"
        story.append(Paragraph(label, S["toc_entry"]))
    story.append(PageBreak())

    # ──────────────────────────────────────────
    # SECÇÃO POR HOST
    # ──────────────────────────────────────────
    for host_idx, h in enumerate(hosts_list):
        ip = h.get("address", "?")
        hostname = h.get("hostname", "")
        os_str   = h.get("os", "")
        mac      = h.get("mac", "")
        vendor   = h.get("vendor", "")
        last_sc  = h.get("last_scanned", "")
        scanned_dt = datetime.fromisoformat(last_sc).strftime("%d/%m/%Y %H:%M:%S") if last_sc else "—"
        open_ports = [p for p in h.get("ports",[]) if p.get("state")=="open"]
        all_ports  = h.get("ports",[])
        vulns      = h.get("vulnerabilities",[])
        mits       = h.get("mitigations",[])
        history    = h.get("scan_history",[])
        sev_order  = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}

        # Cabeçalho do host
        story.append(Paragraph(f"HOST {host_idx+1}", S["cover_sub"]))
        title_str = ip
        if hostname: title_str += f"  ({hostname})"
        story.append(Paragraph(title_str, S["host_title"]))

        meta_parts = []
        if os_str:  meta_parts.append(f"OS: {os_str[:70]}")
        if mac:     meta_parts.append(f"MAC: {mac}" + (f" ({vendor})" if vendor else ""))
        meta_parts.append(f"Scaneado: {scanned_dt}")
        meta_parts.append(f"Portas abertas: {len(open_ports)}")
        meta_parts.append(f"Vulnerabilidades: {len(vulns)}")
        story.append(Paragraph("   |   ".join(meta_parts), S["host_meta"]))
        story.append(HRFlowable(width="100%", thickness=0.7, color=C_BORDER, spaceAfter=6))

        # Mini-sumário de severidades
        crit_h = [v for v in vulns if v.get("severity")=="CRITICAL"]
        high_h = [v for v in vulns if v.get("severity")=="HIGH"]
        med_h  = [v for v in vulns if v.get("severity")=="MEDIUM"]
        low_h  = [v for v in vulns if v.get("severity")=="LOW"]
        if vulns:
            sev_data = [[
                f"{len(crit_h)}\nCRÍTICAS",
                f"{len(high_h)}\nALTAS",
                f"{len(med_h)}\nMÉDIAS",
                f"{len(low_h)}\nBAIXAS",
            ]]
            sev_tbl = Table(sev_data, colWidths=[3.9*cm]*4)
            sev_tbl.setStyle(TableStyle([
                ("FONTNAME",  (0,0),(-1,-1), "Helvetica-Bold"),
                ("FONTSIZE",  (0,0),(-1,-1), 9),
                ("ALIGN",     (0,0),(-1,-1), "CENTER"),
                ("VALIGN",    (0,0),(-1,-1), "MIDDLE"),
                ("TOPPADDING",(0,0),(-1,-1), 8),
                ("BOTTOMPADDING",(0,0),(-1,-1), 8),
                ("BACKGROUND",(0,0),(0,0), colors.HexColor("#1a0508")),
                ("BACKGROUND",(1,0),(1,0), colors.HexColor("#1a1005")),
                ("BACKGROUND",(2,0),(2,0), colors.HexColor("#100820")),
                ("BACKGROUND",(3,0),(3,0), colors.HexColor("#021520")),
                ("TEXTCOLOR", (0,0),(0,0), C_RED),
                ("TEXTCOLOR", (1,0),(1,0), C_AMB),
                ("TEXTCOLOR", (2,0),(2,0), C_PUR),
                ("TEXTCOLOR", (3,0),(3,0), C_ACC),
                ("GRID",      (0,0),(-1,-1), 0.5, C_BORDER),
            ]))
            story.append(sev_tbl)
            story.append(Spacer(1, 0.3*cm))

        # ── PORTAS E SERVIÇOS ──
        story.append(Paragraph(f"1. PORTAS E SERVIÇOS  ({len(open_ports)} abertas)", S["sec_title"]))
        if open_ports:
            port_rows = [["PORTA", "ESTADO", "SERVIÇO", "VERSÃO / BANNER"]]
            for p in open_ports:
                ver = (p.get("version") or "—")[:55]
                has_v = any(v.get("port")==p.get("port") for v in vulns)
                port_str = f"{p.get('port')}/{p.get('protocol','tcp')}"
                port_rows.append([port_str, p.get("state",""), p.get("service",""), ver])
            # Closed/filtered
            closed = [p for p in all_ports if p.get("state")!="open"]
            if closed:
                ports_closed_str = ", ".join(f"{p.get('port')}" for p in closed[:30])
                if len(closed)>30: ports_closed_str += f" ... (+{len(closed)-30})"
                port_rows.append([f"FECHADAS/FILTRADAS ({len(closed)})", "", "", ports_closed_str])

            col_w = [2.5*cm, 2*cm, 3*cm, 8.5*cm]
            pt = Table(port_rows, colWidths=col_w, repeatRows=1)
            ts_pt = TableStyle([
                # Header
                ("BACKGROUND",    (0,0),(-1,0), C_SURF),
                ("TEXTCOLOR",     (0,0),(-1,0), C_TXT2),
                ("FONTNAME",      (0,0),(-1,0), "Helvetica-Bold"),
                ("FONTSIZE",      (0,0),(-1,0), 8),
                ("ALIGN",         (0,0),(-1,0), "LEFT"),
                ("TOPPADDING",    (0,0),(-1,0), 6),
                ("BOTTOMPADDING", (0,0),(-1,0), 6),
                # Body
                ("FONTNAME",      (0,1),(-1,-1), "Courier"),
                ("FONTSIZE",      (0,1),(-1,-1), 8.5),
                ("TEXTCOLOR",     (0,1),(0,-1),  C_ACC),   # porta
                ("TEXTCOLOR",     (1,1),(1,-1),  C_GRN),   # estado
                ("TEXTCOLOR",     (2,1),(2,-1),  C_TXT),   # serviço
                ("TEXTCOLOR",     (3,1),(3,-1),  C_TXT2),  # versão
                ("TOPPADDING",    (0,1),(-1,-1), 5),
                ("BOTTOMPADDING", (0,1),(-1,-1), 5),
                ("ROWBACKGROUNDS",(0,1),(-1,-1), [colors.HexColor("#0b1120"), colors.HexColor("#0e1628")]),
                ("GRID",          (0,0),(-1,-1), 0.3, C_BORDER),
                ("LINEBELOW",     (0,0),(-1,0),  1, C_BORDER),
            ])
            # Destacar linha "FECHADAS"
            if len(port_rows) > len(open_ports) + 1:
                last = len(port_rows) - 1
                ts_pt.add("TEXTCOLOR",  (0,last),(0,last), C_TXT2)
                ts_pt.add("TEXTCOLOR",  (3,last),(3,last), C_TXT2)
                ts_pt.add("BACKGROUND", (0,last),(-1,last), colors.HexColor("#060a12"))
                ts_pt.add("FONTNAME",   (0,last),(-1,last), "Courier")
                ts_pt.add("FONTSIZE",   (0,last),(-1,last), 7.5)
            pt.setStyle(ts_pt)
            story.append(pt)
            story.append(Spacer(1, 0.3*cm))

            # Scripts NSE por porta (se existirem)
            ports_with_scripts = [p for p in open_ports if p.get("scripts")]
            if ports_with_scripts:
                story.append(Paragraph("SCRIPTS NSE DETECTADOS", S["label"]))
                for p in ports_with_scripts:
                    scripts = p.get("scripts", [])
                    if not scripts: continue
                    story.append(Paragraph(
                        f"Porta {p.get('port')}/{p.get('protocol','tcp')} — {p.get('service','')}",
                        S["body2"]
                    ))
                    for s in scripts[:20]:
                        is_v = any(k in s.upper() for k in ["VULN","CVE","EXPLOIT","BACKDOOR","WEAK"])
                        sc = S["vuln_title"] if is_v else S["step"]
                        story.append(Paragraph(f"  {'[!] ' if is_v else '    '}{s[:120]}", sc))
                story.append(Spacer(1, 0.2*cm))
        else:
            story.append(Paragraph("Nenhuma porta aberta detectada.", S["body2"]))

        # ── VULNERABILIDADES ──
        story.append(Paragraph(f"2. VULNERABILIDADES DETECTADAS  ({len(vulns)})", S["sec_title"]))
        if vulns:
            for v in sorted(vulns, key=lambda x: sev_order.get(x.get("severity","HIGH"),5)):
                sev = v.get("severity","HIGH")
                col_sev, bg_sev = SEV_COLORS.get(sev, (C_TXT2, C_SURF))
                vuln_data = [
                    [Paragraph(f"[{sev}]  Porta {v.get('port','?')} — {v.get('service','')}", S["vuln_title"]),
                     Paragraph(v.get("cve","") or "", S["body2"])],
                    [Paragraph(v.get("detail",""), S["body2"]), ""],
                ]
                vt = Table(vuln_data, colWidths=[12*cm, 4*cm])
                vt.setStyle(TableStyle([
                    ("BACKGROUND",    (0,0),(-1,-1), bg_sev),
                    ("TEXTCOLOR",     (0,0),(0,0),   col_sev),
                    ("TEXTCOLOR",     (1,0),(1,0),   C_ACC),
                    ("FONTNAME",      (1,0),(1,0),   "Courier-Bold"),
                    ("FONTSIZE",      (1,0),(1,0),   8),
                    ("ALIGN",         (1,0),(1,0),   "RIGHT"),
                    ("TOPPADDING",    (0,0),(-1,-1), 6),
                    ("BOTTOMPADDING", (0,0),(-1,-1), 6),
                    ("LEFTPADDING",   (0,0),(-1,-1), 8),
                    ("RIGHTPADDING",  (0,0),(-1,-1), 8),
                    ("SPAN",          (0,1),(1,1)),
                    ("LINEABOVE",     (0,0),(-1,0),  1, col_sev),
                    ("LINEBELOW",     (0,-1),(-1,-1),0.3, C_BORDER),
                ]))
                story.append(vt)
                story.append(Spacer(1, 0.15*cm))
        else:
            story.append(Paragraph("✓  Nenhuma vulnerabilidade crítica detectada pelos scripts NSE.", S["body"]))

        # ── MITIGAÇÕES ──
        story.append(Paragraph(f"3. MITIGAÇÕES RECOMENDADAS  ({len(mits)})", S["sec_title"]))
        if mits:
            for mi, m in enumerate(mits):
                sev = m.get("severity","HIGH")
                col_sev, bg_sev = SEV_COLORS.get(sev, (C_TXT2, C_SURF))
                story.append(KeepTogether([
                    Paragraph(f"[{sev}]  {m.get('title','')}  {'  CVSS '+m.get('cvss') if m.get('cvss') else ''}", S["mit_title"]),
                ]))
                story.append(Paragraph(m.get("description",""), S["body2"]))
                if m.get("fix"):
                    story.append(Paragraph("Como Resolver:", S["label"]))
                    for step in m["fix"]:
                        story.append(Paragraph(f"›  {step}", S["step"]))
                if m.get("commands"):
                    story.append(Paragraph("Comandos:", S["label"]))
                    cmd_text = "\n".join(c for c in m["commands"])
                    story.append(Preformatted(cmd_text, S["cmd"]))
                story.append(Spacer(1, 0.3*cm))
                story.append(HRFlowable(width="100%", thickness=0.3, color=C_BORDER, spaceAfter=4))
        else:
            story.append(Paragraph("✓  Nenhuma mitigação específica identificada.", S["body"]))

        # ── HISTÓRICO DE SCANS ──
        story.append(Paragraph(f"4. HISTÓRICO DE SCANS  ({len(history)} entradas)", S["sec_title"]))
        if history:
            # Tabela de resumo de scans
            hist_rows = [["SCAN", "COMANDO", "HORA", "DURAÇÃO", "PORTAS", "VULNS", "LINHAS"]]
            for entry in history:
                stats = entry.get("stats", {})
                has_err = stats.get("has_error", False)
                started = entry.get("started_at","")
                finished = entry.get("finished_at","")
                time_str = datetime.fromisoformat(started).strftime("%H:%M:%S") if started else "—"
                dur_str = "—"
                if started and finished:
                    try:
                        ms = (datetime.fromisoformat(finished) - datetime.fromisoformat(started)).total_seconds()*1000
                        dur_str = f"{ms:.0f}ms" if ms<1000 else f"{ms/1000:.1f}s"
                    except: pass
                ports_f = ",".join(str(p) for p in (stats.get("open_ports_found") or [])[:6])
                if len(stats.get("open_ports_found") or []) > 6:
                    ports_f += "…"
                v_count = str(stats.get("vulns_found",0) or 0)
                icon = "✗" if has_err else ("!" if int(v_count)>0 else "✓")
                cmd_short = (entry.get("cmd","") or "")[:45]
                hist_rows.append([
                    f"{icon} {entry.get('scan_name',entry.get('scan_id',''))}"[:30],
                    cmd_short,
                    time_str, dur_str,
                    ports_f or "—", v_count,
                    str(stats.get("lines",0))
                ])
            ht = Table(hist_rows, colWidths=[3.2*cm, 4.8*cm, 1.5*cm, 1.4*cm, 2.2*cm, 1.0*cm, 1.0*cm],
                       repeatRows=1)
            ht.setStyle(TableStyle([
                ("BACKGROUND",    (0,0),(-1,0), C_SURF),
                ("TEXTCOLOR",     (0,0),(-1,0), C_TXT2),
                ("FONTNAME",      (0,0),(-1,0), "Helvetica-Bold"),
                ("FONTSIZE",      (0,0),(-1,0), 7.5),
                ("TOPPADDING",    (0,0),(-1,0), 5),
                ("BOTTOMPADDING", (0,0),(-1,0), 5),
                ("FONTNAME",      (0,1),(-1,-1), "Courier"),
                ("FONTSIZE",      (0,1),(-1,-1), 7.5),
                ("TEXTCOLOR",     (0,1),(-1,-1), C_TXT2),
                ("TEXTCOLOR",     (1,1),(1,-1),  C_TXT2),
                ("TOPPADDING",    (0,1),(-1,-1), 4),
                ("BOTTOMPADDING", (0,1),(-1,-1), 4),
                ("ROWBACKGROUNDS",(0,1),(-1,-1), [colors.HexColor("#0b1120"), colors.HexColor("#0e1628")]),
                ("GRID",          (0,0),(-1,-1), 0.3, C_BORDER),
                ("LINEBELOW",     (0,0),(-1,0),  0.8, C_BORDER),
            ]))
            story.append(ht)
            story.append(Spacer(1, 0.5*cm))

            # Output raw de cada scan
            story.append(Paragraph("OUTPUT RAW POR SCAN", S["label"]))
            story.append(Spacer(1, 0.2*cm))
            for entry in history:
                raw = entry.get("raw","").strip()
                if not raw: continue
                story.append(Paragraph(
                    f"► {entry.get('scan_name','?')}  |  {entry.get('cmd','')}",
                    S["body2"]
                ))
                # Truncar output muito longo
                raw_lines = raw.split("\n")
                if len(raw_lines) > 120:
                    raw_display = "\n".join(raw_lines[:120]) + f"\n... [+{len(raw_lines)-120} linhas omitidas]"
                else:
                    raw_display = raw
                story.append(Preformatted(raw_display, S["mono_raw"]))
                story.append(Spacer(1, 0.3*cm))
        else:
            story.append(Paragraph("Nenhum scan registado ainda.", S["body2"]))

        # Quebra de página entre hosts (não no último)
        if host_idx < len(hosts_list) - 1:
            story.append(PageBreak())

    # ──────────────────────────────────────────
    # RODAPÉ + GERAR PDF
    # ──────────────────────────────────────────
    def on_page(canvas_obj, doc):
        canvas_obj.saveState()
        canvas_obj.setFillColor(C_BORDER)
        canvas_obj.rect(0, 0, PAGE_W, 1*cm, fill=1, stroke=0)
        canvas_obj.setFont("Courier", 7)
        canvas_obj.setFillColor(C_TXT2)
        canvas_obj.drawString(1.5*cm, 0.35*cm, f"KaliScan v2 — Relatório de Segurança — {generated}")
        canvas_obj.drawRightString(PAGE_W - 1.5*cm, 0.35*cm, f"Página {doc.page}")
        canvas_obj.setFillColor(C_DARK)
        canvas_obj.rect(0, PAGE_H - 0.8*cm, PAGE_W, 0.8*cm, fill=1, stroke=0)
        canvas_obj.setFont("Courier-Bold", 7.5)
        canvas_obj.setFillColor(C_ACC)
        canvas_obj.drawString(1.5*cm, PAGE_H - 0.52*cm, "KALISCAN v2")
        canvas_obj.setFillColor(C_TXT2)
        canvas_obj.drawRightString(PAGE_W - 1.5*cm, PAGE_H - 0.52*cm,
                                   f"{network}  |  {local_ip}")
        canvas_obj.restoreState()

    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=1.5*cm, rightMargin=1.5*cm,
        topMargin=1.2*cm, bottomMargin=1.5*cm,
        title="KaliScan v2 — Relatório de Segurança",
        author="KaliScan v2",
        subject=f"Network Security Report — {network}"
    )
    doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
    return buf.getvalue()


def _esc(s):
    if not s: return ""
    return str(s).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace('"','&quot;')

if __name__ == "__main__":
    net, lip = get_local_network()
    state["network"] = net
    state["local_ip"] = lip

    # Iniciar thread de auto-refresh
    t = threading.Thread(target=auto_sweep_worker, daemon=True)
    t.start()

    print("\n" + "═"*52)
    print("  KaliScan v2 — Network Scanner GUI")
    print("═"*52)
    if os.geteuid() != 0:
        print("  ⚠  Execute com sudo para SYN/OS scans")
    print(f"  IP Local  : {lip}")
    print(f"  Rede      : {net}")
    print(f"  Interface : http://127.0.0.1:5000")
    print(f"  Refresh   : automático a cada 5 minutos")
    print("═"*52 + "\n")
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
