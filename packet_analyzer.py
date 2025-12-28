#!/usr/bin/env python3
# simple_packet_analyzer.py
"""
Хялбар пакет шинжилгээ хийх модуль
pandas, plotly-гүйгээр
"""

import json
from datetime import datetime
from collections import defaultdict, Counter

class SimplePacketAnalyzer:
    def __init__(self, packets=None):
        self.packets = packets or []
    
    def set_packets(self, packets):
        """Пакетуудыг тохируулах"""
        self.packets = packets
    
    def get_protocol_distribution(self):
        """Протоколын тархалт"""
        if not self.packets:
            return {}
        
        protocol_count = Counter()
        for packet in self.packets:
            protocol = packet.get('protocol', 'Unknown')
            protocol_count[protocol] += 1
        
        return dict(protocol_count)
    
    def get_top_talkers(self, top_n=10):
        """Хамгийн их пакет илгээсэн IP хаягууд"""
        if not self.packets:
            return {'sources': {}, 'destinations': {}}
        
        src_count = Counter()
        dst_count = Counter()
        
        for packet in self.packets:
            src_ip = packet.get('src_ip')
            dst_ip = packet.get('dst_ip')
            
            if src_ip:
                src_count[src_ip] += 1
            if dst_ip:
                dst_count[dst_ip] += 1
        
        return {
            'sources': dict(src_count.most_common(top_n)),
            'destinations': dict(dst_count.most_common(top_n))
        }
    
    def get_top_ports(self, top_n=10):
        """Хамгийн их хэрэглэгдсэн портууд"""
        if not self.packets:
            return {'source_ports': {}, 'destination_ports': {}}
        
        src_port_count = Counter()
        dst_port_count = Counter()
        
        for packet in self.packets:
            src_port = packet.get('src_port')
            dst_port = packet.get('dst_port')
            
            if src_port and src_port > 0:
                src_port_count[str(src_port)] += 1
            if dst_port and dst_port > 0:
                dst_port_count[str(dst_port)] += 1
        
        return {
            'source_ports': dict(src_port_count.most_common(top_n)),
            'destination_ports': dict(dst_port_count.most_common(top_n))
        }
    
    def get_traffic_timeline(self):
        """Цагийн дагуух трафик"""
        if not self.packets:
            return {}
        
        timeline = defaultdict(int)
        for packet in self.packets:
            timestamp = packet.get('timestamp', '')
            if timestamp:
                try:
                    # Хугацааг 'HH:MM' хэлбэрт оруулах
                    dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    minute_key = dt.strftime('%H:%M')
                    timeline[minute_key] += 1
                except:
                    pass
        
        # Эрэмбэлэх
        sorted_timeline = dict(sorted(timeline.items()))
        return sorted_timeline
    
    def get_packet_size_distribution(self):
        """Пакетын хэмжээний тархалт"""
        if not self.packets:
            return {}
        
        size_bins = {
            '<64': 0,
            '64-128': 0,
            '128-256': 0,
            '256-512': 0,
            '512-1024': 0,
            '1024-1500': 0,
            '>1500': 0
        }
        
        for packet in self.packets:
            size = packet.get('size', 0)
            
            if size < 64:
                size_bins['<64'] += 1
            elif size < 128:
                size_bins['64-128'] += 1
            elif size < 256:
                size_bins['128-256'] += 1
            elif size < 512:
                size_bins['256-512'] += 1
            elif size < 1024:
                size_bins['512-1024'] += 1
            elif size < 1500:
                size_bins['1024-1500'] += 1
            else:
                size_bins['>1500'] += 1
        
        return size_bins
    
    def detect_anomalies(self):
        """Хэвийн бус үйлдлийг илрүүлэх"""
        anomalies = []
        
        if not self.packets:
            return anomalies
        
        # 1. ICMP flood
        icmp_count = sum(1 for p in self.packets if p.get('protocol') == 'ICMP')
        if icmp_count > 100:
            anomalies.append({
                'type': 'ICMP Flood',
                'severity': 'high',
                'message': f'Хэт их ICMP пакет илэрлээ: {icmp_count}',
                'timestamp': datetime.now().isoformat()
            })
        
        # 2. Port scanning
        dst_ports = set()
        for packet in self.packets:
            port = packet.get('dst_port')
            if port:
                dst_ports.add(str(port))
        
        if len(dst_ports) > 50:
            anomalies.append({
                'type': 'Port Scan',
                'severity': 'medium',
                'message': f'Порт сканер илэрлээ: {len(dst_ports)} өөр порт',
                'timestamp': datetime.now().isoformat()
            })
        
        # 3. Small packets
        small_packets = sum(1 for p in self.packets if p.get('size', 0) < 40)
        if small_packets > 50:
            anomalies.append({
                'type': 'Small Packets',
                'severity': 'low',
                'message': f'Хэт жижиг пакетууд илэрлээ: {small_packets}',
                'timestamp': datetime.now().isoformat()
            })
        
        # 4. High TTL
        high_ttl = sum(1 for p in self.packets if p.get('ttl', 0) > 128)
        if high_ttl > 10:
            anomalies.append({
                'type': 'High TTL',
                'severity': 'low',
                'message': f'Өндөр TTL утгатай пакетууд: {high_ttl}',
                'timestamp': datetime.now().isoformat()
            })
        
        return anomalies
    
    def get_conversations(self):
        """Хоорондын харилцан яриа"""
        if not self.packets:
            return []
        
        conversations_dict = defaultdict(lambda: {
            'packet_count': 0,
            'total_bytes': 0,
            'protocols': set(),
            'ports': set()
        })
        
        for packet in self.packets:
            src = packet.get('src_ip', '')
            dst = packet.get('dst_ip', '')
            
            if src and dst:
                key = f"{src}-{dst}"
                conv = conversations_dict[key]
                conv['packet_count'] += 1
                conv['total_bytes'] += packet.get('size', 0)
                conv['protocols'].add(packet.get('protocol', 'Unknown'))
                
                dst_port = packet.get('dst_port')
                if dst_port:
                    conv['ports'].add(str(dst_port))
        
        # Жагсаалт болгон хувиргах
        conversations = []
        for key, conv in conversations_dict.items():
            src, dst = key.split('-')
            conversations.append({
                'source': src,
                'destination': dst,
                'packet_count': conv['packet_count'],
                'total_bytes': conv['total_bytes'],
                'protocols': list(conv['protocols'])[:3],
                'ports': list(conv['ports'])[:5]
            })
        
        # Эрэмбэлэх
        conversations.sort(key=lambda x: x['packet_count'], reverse=True)
        return conversations[:20]
    
    def get_summary_stats(self):
        """Нийт статистик мэдээлэл"""
        if not self.packets:
            return {
                'total_packets': 0,
                'total_bytes': 0,
                'avg_packet_size': 0,
                'unique_ips': 0,
                'unique_ports': 0,
                'time_range': 'N/A'
            }
        
        total_packets = len(self.packets)
        total_bytes = sum(p.get('size', 0) for p in self.packets)
        avg_size = total_bytes / total_packets if total_packets > 0 else 0
        
        # Өөр IP хаягууд
        unique_ips = set()
        for packet in self.packets:
            src_ip = packet.get('src_ip')
            dst_ip = packet.get('dst_ip')
            
            if src_ip:
                unique_ips.add(src_ip)
            if dst_ip:
                unique_ips.add(dst_ip)
        
        # Өөр портууд
        unique_ports = set()
        for packet in self.packets:
            src_port = packet.get('src_port')
            dst_port = packet.get('dst_port')
            
            if src_port:
                unique_ports.add(str(src_port))
            if dst_port:
                unique_ports.add(str(dst_port))
        
        # Хугацааны хүрээ
        timestamps = []
        for packet in self.packets:
            ts = packet.get('timestamp')
            if ts:
                try:
                    dt = datetime.fromisoformat(ts.replace('Z', '+00:00'))
                    timestamps.append(dt)
                except:
                    pass
        
        if timestamps:
            min_time = min(timestamps)
            max_time = max(timestamps)
            time_range = f"{min_time.strftime('%H:%M:%S')} - {max_time.strftime('%H:%M:%S')}"
        else:
            time_range = 'N/A'
        
        return {
            'total_packets': total_packets,
            'total_bytes': total_bytes,
            'avg_packet_size': round(avg_size, 2),
            'unique_ips': len(unique_ips),
            'unique_ports': len(unique_ports),
            'time_range': time_range
        }
    
    def export_to_json(self, filename='packet_analysis.json'):
        """Шинжилгээг JSON файлд экспортлох"""
        analysis_data = {
            'summary': self.get_summary_stats(),
            'protocol_distribution': self.get_protocol_distribution(),
            'top_talkers': self.get_top_talkers(),
            'timeline': self.get_traffic_timeline(),
            'anomalies': self.detect_anomalies(),
            'conversations': self.get_conversations()[:10],
            'timestamp': datetime.now().isoformat()
        }
        
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(analysis_data, f, indent=2, ensure_ascii=False)
            return True
        except Exception as e:
            print(f"[!] JSON экспорт алдаа: {e}")
            return False

# Тест код
if __name__ == "__main__":
    # Жишээ пакетууд
    sample_packets = [
        {
            'timestamp': '2024-01-01T10:00:00',
            'src_ip': '192.168.1.100',
            'dst_ip': '8.8.8.8',
            'protocol': 'TCP',
            'size': 1500,
            'src_port': 54321,
            'dst_port': 80,
            'ttl': 64
        },
        {
            'timestamp': '2024-01-01T10:00:01',
            'src_ip': '192.168.1.100',
            'dst_ip': '8.8.8.8',
            'protocol': 'TCP',
            'size': 800,
            'src_port': 54321,
            'dst_port': 80,
            'ttl': 64
        },
        {
            'timestamp': '2024-01-01T10:00:02',
            'src_ip': '192.168.1.101',
            'dst_ip': '8.8.4.4',
            'protocol': 'UDP',
            'size': 200,
            'src_port': 12345,
            'dst_port': 53,
            'ttl': 64
        }
    ]
    
    analyzer = SimplePacketAnalyzer(sample_packets)
    
    print("Хялбар пакет шинжилгээ тест:")
    print(f"Нийт пакет: {analyzer.get_summary_stats()['total_packets']}")
    print(f"Протоколууд: {analyzer.get_protocol_distribution()}")
    print(f"Топ IP: {analyzer.get_top_talkers()}")
    print(f"Топ портууд: {analyzer.get_top_ports()}")
    
    anomalies = analyzer.detect_anomalies()
    if anomalies:
        print(f"Аномали: {anomalies}")
    
    # Экспортлох
    analyzer.export_to_json('test_analysis.json')
    print("Анализ файл хадгалсан: test_analysis.json")