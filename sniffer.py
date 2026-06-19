from scapy.all import sniff, IP, ICMP, TCP , UDP
import subprocess 
import socket
import atexit
import time
import sqlite3
import datetime
import yaml
import sys
import joblib
import click





def load_config():
    try:
        with open('config.yaml', 'r') as file:
            return yaml.safe_load(file)
    except FileNotFoundError:
        print("[ERROR] config.yaml not found!")
        sys.exit(1)


config = load_config()


WINDOW_SECONDS = config['network']['analysis_window']
ACTIVE_PROFILE = config['active_profile']
PACKET_LIMIT = config['security_profiles'][ACTIVE_PROFILE]['packet_limit']
DB_FILE = config['database']['file_name']
PORT_SCAN_LIMIT = config['security_profiles'][ACTIVE_PROFILE]['port_scan_limit']


print(f"[*] loaded profile: {ACTIVE_PROFILE.upper()} (Limit: {PACKET_LIMIT} packets/{WINDOW_SECONDS}s)")


def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    ip_source TEXT,
                    attack_type TEXT,
                    packet_count INTEGER
                )
            ''')
    

    conn.commit()
    conn.close()



def log_attack_to_db(ip_src, attack_type, count):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute(''' 
        INSERT INTO alerts (timestamp, ip_source, attack_type, packet_count)
        VALUES (?, ?, ?, ?)
    ''', (now, ip_src, attack_type, count))
    conn.commit()
    conn.close()




def get_my_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"
    

my_ip = get_my_ip()

print(f"[DEBUG] Protecting IP: {my_ip}")

print(f"[*] Loading AI model...")
try:
    ml_model = joblib.load("rf_model.pkl")
    print(f"model loaded")
except FileNotFoundError:
    print(f"can't find the model in question")
    sys.exit(1)
    

blocked_ips = set()
traffic_stats = {}
window_start = time.time()


def process_packet(packet):
    global window_start, traffic_stats
    if IP in packet:
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        if ip_dst == my_ip:
            if ip_src in blocked_ips:
                return
            
            if ip_src not in traffic_stats:
                traffic_stats[ip_src] = {
                    'icmp_count': 0, 
                    'tcp_ports': set(),
                    'tcp_count': 0,
                    'udp_count':0
                    }
                
            if ICMP in packet:
                traffic_stats[ip_src]['icmp_count'] += 1
            elif TCP in packet:
                traffic_stats[ip_src]['tcp_count'] +=1
                traffic_stats[ip_src]['tcp_ports'].add(packet[TCP].dport)

            elif UDP in packet:
                traffic_stats[ip_src]['udp_count'] +=1
            current_time = time.time()

            if current_time - window_start >= WINDOW_SECONDS:

                print(f"\n[*] Analyzing {WINDOW_SECONDS} second Window...")
                
                for ip, stats in list(traffic_stats.items()):
                    pings = stats['icmp_count']
                    ports_scanned = len(stats['tcp_ports'])
                    tcp_pkts = stats['tcp_count']
                    udp_pkts = stats['udp_count']
                    print(f" [{ip}] ICMP:{pings} | TCP Ports:{ports_scanned} | TCP Pkts:{tcp_pkts} | UDP Pkts:{udp_pkts}")
                    
                    features = [[pings, ports_scanned, tcp_pkts, udp_pkts]]
                    
                    prediction = ml_model.predict(features)[0]

                    if prediction == 1:
                        print(f"[threat detected] AI flagged {ip} as malicious!")

                        attack_type = "AI_generic_attack"
                        if pings > 50: attack_type = "Icmp_Flood"
                        elif ports_scanned > 20: attack_type = "Port_Scan"
                        elif tcp_pkts > 100: attack_type = "TCP_FLOOD"
                        elif udp_pkts > 100: attack_type = "UDP_FLOOD"

                        log_attack_to_db(ip, attack_type, max(pings,ports_scanned, tcp_pkts, udp_pkts))
                        block_ip(ip)

                    else:
                        print(f"[oK] {ip} is normal.")

                traffic_stats.clear()
                window_start = current_time


def block_ip(ip_address):
    if ip_address == my_ip or ip_address in blocked_ips:
        return
    
    print(f"[ACTION]: Blocking malicious IP {ip_address}")
    subprocess.run(["iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP"], check=True)
    blocked_ips.add(ip_address)

    print(f"[SUCCESS] {ip_address} is blocked now!")

def cleanup_on_exit():
    print("\n[INFO] netshield stopped. Executing cleanup...")
    if len(blocked_ips) > 0:
        try:
            choice = input(f"Do you want to unblock the {len(blocked_ips)} blocked IPS? (y/n): ")
            if choice.lower() == 'y':
                for ip in blocked_ips:
                    print(f"[CLEANUP] Unblocking {ip}...")
                    subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], check=True)
                print("All IPs unblocked.")
            else:
                print("IPs are still blocked. Rules remain active.")
        except Exception as e:
            print("\n[WARNING] Input interrupted. Leaving rules active.")
    else:
        print("[INFO] No IPs were blocked during this session.")


@click.group()
def cli():
    """SentryAI - Intelligent Firewall & Intrusion Prevention System"""
    pass


@cli.command()
def start():
    """Start the SentryAI NIPS engine."""
    init_db()
    atexit.register(cleanup_on_exit)

    print("netshield activating, listening")
    print("press Ctrl+C to stop.")
    sniff(filter="ip", prn=process_packet, store=False)


@cli.command()
def logs():
    """Display blocked attack logs from the database."""
    try:
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute("SELECT timestamp, ip_source, attack_type, packet_count FROM alerts")
        rows = cursor.fetchall()

        if not rows:
            print("[INFO] No attacks have been logged yet.")
            conn.close()
            return

        print()
        print(f"{'TIMESTAMP':<20} | {'IP SOURCE':<15} | {'ATTACK TYPE':<20} | {'COUNT'}")
        print("-" * 75)
        for row in rows:
            print(f"{row[0]:<20} | {row[1]:<15} | {row[2]:<20} | {row[3]}")
        print()

        conn.close()
    except sqlite3.OperationalError as e:
        print(f"[ERROR] Could not read database: {e}")
        print("[INFO] Start the engine first with: sudo python3 sniffer.py start")


if __name__ == '__main__':
    cli()