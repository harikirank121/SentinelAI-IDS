import time
from collections import defaultdict

class FeatureExtractor:
    def __init__(self, window_size=10):
        self.window_size = window_size # seconds
        self.packet_counts = defaultdict(int)
        self.syn_counts = defaultdict(int)
        self.failed_auth_counts = defaultdict(int)
        self.connection_history = defaultdict(list)
        self.start_time = time.time()

    def extract_features(self, packet):
        """
        Extracts features from a single packet and returns window-based statistics.
        Actually, for real-time, we might need a sliding window or a buffer.
        """
        # Simplified feature extraction for demo
        # In a real system, we'd maintain a stateful tracker for connections
        
        current_time = time.time()
        # Mocking some feature logic based on packet info
        # This should be called by the sniffer
        
        # In this implementation, the sniffer will pass raw packet data
        # and we'll calculate rates.
        pass

    def get_features_for_ip(self, ip_stats):
        """
        ip_stats: a dict containing recent packet info for an IP
        """
        packet_rate = ip_stats.get('packet_count', 0) / self.window_size
        conn_freq = ip_stats.get('conn_count', 0) / self.window_size
        syn_count = ip_stats.get('syn_count', 0)
        failed_attempts = ip_stats.get('failed_attempts', 0)
        avg_pkt_size = ip_stats.get('total_size', 0) / max(1, ip_stats.get('packet_count', 1))
        
        return [packet_rate, conn_freq, syn_count, failed_attempts, avg_pkt_size]
