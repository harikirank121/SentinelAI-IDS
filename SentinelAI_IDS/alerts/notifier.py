import logging
import os

class AlertSystem:
    def __init__(self):
        self.logger = logging.getLogger("SentinelAI_Alerts")
        self.logger.setLevel(logging.INFO)
        
        if not os.path.exists('logs'):
            os.makedirs('logs')
            
        handler = logging.FileHandler('logs/attacks.log')
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        handler.setFormatter(formatter)
        self.logger.addHandler(handler)

    def send_alert(self, attack_log):
        alert_msg = f"ATTACK DETECTED: {attack_log.attack_type} | Severity: {attack_log.severity} | Source: {attack_log.src_ip}"
        print(f"[!] {alert_msg}")
        self.logger.info(alert_msg)
        
        # Advanced features like Email can be added here
        # Example:
        # if attack_log.severity == 'Critical':
        #     self._send_email_alert(alert_msg)

    def _send_email_alert(self, message):
        # Email logic here
        pass
