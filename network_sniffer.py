#!/usr/bin/env python3
# network_sniffer.py
"""
Сүлжээний пакет баригч модуль
Wireshark-тай төстэй функциональ
"""

import threading
import time
import json
from datetime import datetime
from collections import defaultdict, Counter
from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP
import socket

class NetworkSniffer:
    def __init__(self, interface='eth0'):
        self.interface = interface
        self.capture_running = False
        self.capture_thread = None
        self.packets = []
        self.packet_count = 0
        self.callbacks = []
        
    def start_capture(self, filter_str='', packet_limit=0):
        """Пакет барих эхлүүлэх"""
        if self.capture_running:
            return False
            
        self.capture_running = True
        self.packets = []
        self.packet_count = 0
        
        def capture_worker():
            try:
                print(f"[*] {self.interface} дээр пакет баригдаж эхлэв...")
                
                if filter_str:
                    sniff(
                        iface=self.interface,
                        filter=filter_str,
                        prn=self._packet_handler,
                        store=0,
                        stop_filter=lambda x: not self.capture_running
                    )
                else:
                    sniff(
                        iface=self.interface,
                        prn=self._packet_handler,
                        store=0,
                        stop_filter=lambda x: not self.capture_running
                    )
                    
            except Exception as e:
                print(f"[!] Барих алдаа: {e}")
                self._notify_callbacks('error', {'error': str(e)})
        
        self.capture_thread = threading.Thread(target=capture_worker)
        self.capture_thread.daemon = True
        self.capture_thread.start()
        return True
    
    def stop_capture(self):
        """Пакет барих зогсоох"""
        self.capture_running = False
        if self.capture_thread:
            self.capture_thread.join(timeout=2)
        return True
    
    def _packet_handler(self, packet):
        """Пакет барих callback функц"""
        if not self.capture_running:
            return
            
        packet_info = self.analyze_packet(packet)
        self.packets.append(packet_info)
        self.packet_count += 1
        
        # Callback функцуудыг дуудах
        self._notify_callbacks('new_packet', packet_info)
        
        # Хэт олон пакет бол эхнийхэс нь устгах
        if len(self.packets) > 10000:
            self.packets.pop(0)
    
    def analyze_packet(self, packet):
        """Пакет шинжилгээ хийх"""
        packet_info = {
            'timestamp': datetime.now().isoformat(),
            'size': len(packet),
            'summary': packet.summary(),
            'raw': bytes(packet).hex() if packet else '',
            'protocols': [],
            'layers': []
        }
        
        # Layer-уудыг задлах
        layer = packet
        while layer:
            layer_name = layer.name
            packet_info['layers'].append(layer_name)
            packet_info['protocols'].append(layer_name)
            layer = layer.payload if hasattr(layer, 'payload') else None
        
        # Ethernet layer
        if Ether in packet:
            eth = packet[Ether]
            packet_info['src_mac'] = eth.src
            packet_info['dst_mac'] = eth.dst
            packet_info['ether_type'] = hex(eth.type)
        
        # IP layer
        if IP in packet:
            ip = packet[IP]
            packet_info['src_ip'] = ip.src
            packet_info['dst_ip'] = ip.dst
            packet_info['ttl'] = ip.ttl
            packet_info['version'] = ip.version
            packet_info['ip_len'] = ip.len
            packet_info['ip_id'] = ip.id
            packet_info['ip_flags'] = str(ip.flags)
            
            # Protocol дугаар
            packet_info['ip_proto'] = ip.proto
            
            # Protocol нэр
            proto_names = {
                1: 'ICMP',
                6: 'TCP',
                17: 'UDP',
                2: 'IGMP',
                89: 'OSPF'
            }
            packet_info['protocol'] = proto_names.get(ip.proto, f'Unknown({ip.proto})')
        
        # TCP layer
        if TCP in packet:
            tcp = packet[TCP]
            packet_info['src_port'] = tcp.sport
            packet_info['dst_port'] = tcp.dport
            packet_info['tcp_seq'] = tcp.seq
            packet_info['tcp_ack'] = tcp.ack
            packet_info['tcp_flags'] = self._parse_tcp_flags(tcp.flags)
            packet_info['tcp_window'] = tcp.window
            packet_info['tcp_urgent'] = tcp.urgptr
            packet_info['protocol'] = 'TCP'
            
            # TCP flags деталь
            flags = tcp.flags
            flag_details = []
            if flags & 0x01: flag_details.append("FIN")
            if flags & 0x02: flag_details.append("SYN")
            if flags & 0x04: flag_details.append("RST")
            if flags & 0x08: flag_details.append("PSH")
            if flags & 0x10: flag_details.append("ACK")
            if flags & 0x20: flag_details.append("URG")
            packet_info['tcp_flag_details'] = flag_details
        
        # UDP layer
        elif UDP in packet:
            udp = packet[UDP]
            packet_info['src_port'] = udp.sport
            packet_info['dst_port'] = udp.dport
            packet_info['udp_len'] = udp.len
            packet_info['protocol'] = 'UDP'
        
        # ICMP layer
        elif ICMP in packet:
            icmp = packet[ICMP]
            packet_info['icmp_type'] = icmp.type
            packet_info['icmp_code'] = icmp.code
            packet_info['icmp_id'] = icmp.id if hasattr(icmp, 'id') else None
            packet_info['icmp_seq'] = icmp.seq if hasattr(icmp, 'seq') else None
            packet_info['protocol'] = 'ICMP'
            
            # ICMP төрлүүд
            icmp_types = {
                0: 'Echo Reply',
                3: 'Destination Unreachable',
                5: 'Redirect Message',
                8: 'Echo Request',
                11: 'Time Exceeded'
            }
            packet_info['icmp_type_name'] = icmp_types.get(icmp.type, f'Unknown({icmp.type})')
        
        # ARP layer
        elif ARP in packet:
            arp = packet[ARP]
            packet_info['arp_op'] = arp.op
            packet_info['arp_src_ip'] = arp.psrc
            packet_info['arp_dst_ip'] = arp.pdst
            packet_info['arp_src_mac'] = arp.hwsrc
            packet_info['arp_dst_mac'] = arp.hwdst
            packet_info['protocol'] = 'ARP'
            packet_info['operation'] = 'request' if arp.op == 1 else 'reply'
        
        # DNS layer (scapy-н нэмэлт)
        try:
            from scapy.layers.dns import DNS
            if DNS in packet:
                dns = packet[DNS]
                packet_info['dns_id'] = dns.id
                packet_info['dns_qr'] = 'Response' if dns.qr else 'Query'
                packet_info['dns_opcode'] = dns.opcode
                packet_info['dns_qdcount'] = dns.qdcount
                if hasattr(dns, 'qd') and dns.qd:
                    packet_info['dns_query'] = dns.qd.qname.decode() if dns.qd.qname else ''
                packet_info['protocol'] = 'DNS'
        except:
            pass
        
        # HTTP detection
        if TCP in packet and packet_info.get('dst_port') in [80, 443, 8080]:
            try:
                raw_data = bytes(packet[TCP].payload)
                if raw_data:
                    text = raw_data[:200].decode('utf-8', errors='ignore')
                    if any(method in text for method in ['GET ', 'POST ', 'PUT ', 'DELETE ', 'HTTP/']):
                        packet_info['protocol'] = 'HTTP'
                        packet_info['http_data'] = text[:100]
            except:
                pass
        
        # Протоколын жагсаалтыг нэгтгэх
        packet_info['protocol_list'] = ' → '.join(packet_info['protocols'][:3])
        
        return packet_info
    
    def _parse_tcp_flags(self, flags):
        """TCP flags унших"""
        flag_names = {
            0x01: 'FIN',
            0x02: 'SYN',
            0x04: 'RST',
            0x08: 'PSH',
            0x10: 'ACK',
            0x20: 'URG',
            0x40: 'ECE',
            0x80: 'CWR'
        }
        
        result = []
        for flag_bit, flag_name in flag_names.items():
            if flags & flag_bit:
                result.append(flag_name)
        
        return ','.join(result) if result else 'None'
    
    def get_packets(self, limit=100):
        """Барьсан пакетуудыг авах"""
        return self.packets[-limit:] if limit > 0 else self.packets
    
    def get_stats(self):
        """Статистик мэдээлэл"""
        protocol_count = Counter()
        ip_count = Counter()
        port_count = Counter()
        
        for packet in self.packets:
            proto = packet.get('protocol', 'Unknown')
            protocol_count[proto] += 1
            
            src_ip = packet.get('src_ip')
            if src_ip:
                ip_count[src_ip] += 1
            
            src_port = packet.get('src_port')
            if src_port:
                port_count[str(src_port)] += 1
        
        return {
            'total_packets': len(self.packets),
            'protocols': dict(protocol_count),
            'top_ips': dict(ip_count.most_common(10)),
            'top_ports': dict(port_count.most_common(10)),
            'capture_running': self.capture_running,
            'interface': self.interface
        }
    
    def add_callback(self, callback_func):
        """Callback функц нэмэх"""
        self.callbacks.append(callback_func)
    
    def _notify_callbacks(self, event_type, data):
        """Бүх callback функцуудыг дуудах"""
        for callback in self.callbacks:
            try:
                callback(event_type, data)
            except:
                pass
    
    def clear_packets(self):
        """Бүх пакетуудыг цэвэрлэх"""
        self.packets = []
        self.packet_count = 0
    
    def save_to_file(self, filename='capture.pcap'):
        """Пакетуудыг файлд хадгалах"""
        try:
            wrpcap(filename, self.packets)
            return True
        except Exception as e:
            print(f"[!] Файл хадгалах алдаа: {e}")
            return False
    
    def load_from_file(self, filename):
        """Пакетуудыг файлаас унших"""
        try:
            packets = rdpcap(filename)
            self.packets = [self.analyze_packet(pkt) for pkt in packets]
            self.packet_count = len(self.packets)
            return True
        except Exception as e:
            print(f"[!] Файл унших алдаа: {e}")
            return False

# Тест код
if __name__ == "__main__":
    def test_callback(event_type, data):
        if event_type == 'new_packet':
            print(f"[Packet] {data.get('src_ip', 'N/A')} -> {data.get('dst_ip', 'N/A')} {data.get('protocol', 'Unknown')}")
    
    sniffer = NetworkSniffer(interface='eth0')
    sniffer.add_callback(test_callback)
    
    print("Сүлжээний сниффер тест эхлэв...")
    print("5 секундын турш пакет барих болно...")
    
    sniffer.start_capture(filter_str='tcp port 80')
    time.sleep(5)
    sniffer.stop_capture()
    
    stats = sniffer.get_stats()
    print(f"\nСтатистик:")
    print(f"Нийт пакет: {stats['total_packets']}")
    print(f"Протоколууд: {stats['protocols']}")