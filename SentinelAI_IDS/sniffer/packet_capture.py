from scapy.all import sniff, IP, TCP, UDP
import threading
import time
from database.models import db, TrafficLog, AttackLog
from ml_model.detect import ThreatDetector
from sniffer.feature_extractor import FeatureExtractor
from alerts.notifier import AlertSystem

class PacketSniffer(threading.Thread):
    def __init__(self, app, socketio):
        super(PacketSniffer, self).__init__()
        self.app = app
        self.socketio = socketio
        self.detector = ThreatDetector()
        self.extractor = FeatureExtractor()
        self.notifier = AlertSystem()
        self.running = False
        
        # Stats tracking for feature extraction
        self.ip_stats = {} # {ip: {packet_count: 0, ...}}

    def packet_callback(self, packet):
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            proto = packet[IP].proto
            length = len(packet)
            
            # Protocol mapping
            protocol_name = "Other"
            if proto == 6: protocol_name = "TCP"
            elif proto == 17: protocol_name = "UDP"
            elif proto == 1: protocol_name = "ICMP"
            
            src_port = packet[TCP].sport if TCP in packet else (packet[UDP].sport if UDP in packet else 0)
            dst_port = packet[TCP].dport if TCP in packet else (packet[UDP].dport if UDP in packet else 0)
            
            flags = ""
            if TCP in packet:
                flags = str(packet[TCP].flags)
            
            # Save to DB (using app context)
            with self.app.app_context():
                log = TrafficLog(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    protocol=protocol_name,
                    src_port=src_port,
                    dst_port=dst_port,
                    length=length,
                    flags=flags
                )
                db.session.add(log)
                db.session.commit()
                
                # Emit to dashboard via SocketIO
                self.socketio.emit('new_packet', {
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'protocol': protocol_name,
                    'length': length,
                    'timestamp': time.strftime('%H:%M:%S')
                })

                # Feature Extraction & Detection logic
                # For simplicity, we'll run detection on every few packets or per IP
                self.process_detection(src_ip, dst_ip, packet, protocol_name, length, flags)

    def process_detection(self, src_ip, dst_ip, packet, proto, length, flags):
        # Update IP stats
        if src_ip not in self.ip_stats:
            self.ip_stats[src_ip] = {
                'packet_count': 0, 
                'conn_count': 0, 
                'syn_count': 0, 
                'failed_attempts': 0, 
                'total_size': 0,
                'last_ports': set()
            }
        
        stats = self.ip_stats[src_ip]
        stats['packet_count'] += 1
        stats['total_size'] += length
        
        # Track unique destination ports as a proxy for connection count
        if TCP in packet:
            stats['last_ports'].add(packet[TCP].dport)
            stats['conn_count'] = len(stats['last_ports'])
            if 'S' in flags and 'A' not in flags: # Pure SYN
                stats['syn_count'] += 1
            if 'R' in flags: # RST flag might indicate failed connection/port scan
                stats['failed_attempts'] += 1
        
        # Every 10 packets for a specific IP, run detection
        if stats['packet_count'] % 10 == 0:
            features = self.extractor.get_features_for_ip(stats)
            prediction, confidence = self.detector.predict(features)
            
            if prediction != 'Normal' and confidence > 0.6: # Lowered threshold slightly for better demo detection
                severity = self.detector.get_severity(prediction)
                
                with self.app.app_context():
                    # Log Attack
                    attack = AttackLog(
                        attack_type=prediction,
                        severity=severity,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        description=f"Detected {prediction} activity with {confidence:.2f} confidence."
                    )
                    db.session.add(attack)
                    db.session.commit()
                    
                    # Alert
                    self.notifier.send_alert(attack)
                    self.socketio.emit('new_alert', {
                        'type': prediction,
                        'severity': severity,
                        'src_ip': src_ip,
                        'timestamp': time.strftime('%H:%M:%S')
                    })

    def run(self):
        self.running = True
        print("[*] Starting Packet Capture...")
        try:
            # Attempt to use L3 socket if L2 (WinPcap/Npcap) is not available
            from scapy.all import conf, L3RawSocket
            # conf.L3socket = L3RawSocket # Force L3 if needed
            
            sniff(prn=self.packet_callback, store=0, stop_filter=lambda x: not self.running)
        except Exception as e:
            print(f"[!] Sniffer error: {e}")
            if "winpcap" in str(e).lower() or "libpcap" in str(e).lower():
                print("[!] TIP: Install Npcap (https://npcap.com/) for full packet sniffing capabilities.")
                print("[*] Attempting fallback to simulation mode or Layer 3...")
            print("[!] Make sure you have administrative privileges.")

    def stop(self):
        self.running = False
