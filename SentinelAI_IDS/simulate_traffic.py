import requests
import time
import random
import sys

# SentinelAI IDS Traffic Simulator
# This script sends simulated traffic data to the Flask API for visualization and testing

BASE_URL = "http://localhost:5000"
USERNAME = "admin"
PASSWORD = "admin123"

class IDSSimulator:
    def __init__(self):
        self.session = requests.Session()
        self.logged_in = False

    def login(self):
        print(f"[*] Attempting login to {BASE_URL}/login...")
        try:
            response = self.session.post(f"{BASE_URL}/login", data={
                'username': USERNAME,
                'password': PASSWORD
            }, allow_redirects=True)
            
            if response.status_code == 200 and "Dashboard" in response.text:
                print("[+] Login Successful!")
                self.logged_in = True
                return True
            else:
                print("[!] Login Failed. Is the Flask app running?")
                return False
        except Exception as e:
            print(f"[!] Connection Error: {e}")
            return False

    def send_data(self, payload):
        if not self.logged_in:
            if not self.login(): return

        try:
            res = self.session.post(f"{BASE_URL}/sniffer/simulate", json=payload)
            return res.status_code == 200
        except:
            return False

    def run(self):
        print("=== SentinelAI IDS Traffic Simulator ===")
        print("[*] Target:", BASE_URL)
        
        if not self.login():
            print("[!] Could not connect to IDS. Please start app.py first.")
            sys.exit(1)

        ips = ["192.168.1.10", "10.0.0.5", "172.16.0.2", "8.8.8.8", "45.33.22.11", "192.168.1.50"]
        protocols = ["TCP", "UDP", "ICMP"]
        attack_types = ["Normal", "Port Scan", "DDoS", "Brute Force"]

        print("[*] Starting simulation loop (Ctrl+C to stop)...")
        try:
            while True:
                is_attack = random.random() < 0.15
                attack_type = random.choice(attack_types[1:]) if is_attack else "Normal"
                
                payload = {
                    'src_ip': random.choice(ips),
                    'dst_ip': "127.0.0.1",
                    'protocol': random.choice(protocols),
                    'length': random.randint(40, 1500),
                    'attack_type': attack_type
                }
                
                success = self.send_data(payload)
                if success:
                    status = f"[!] ALERT: {attack_type}" if is_attack else "[*] Packet Sent"
                    print(f"{status} | {payload['src_ip']} -> {payload['dst_ip']}")
                else:
                    print("[!] Failed to send data.")
                
                time.sleep(random.uniform(0.5, 2.0))
        except KeyboardInterrupt:
            print("\n[*] Simulation stopped.")

if __name__ == "__main__":
    sim = IDSSimulator()
    sim.run()
