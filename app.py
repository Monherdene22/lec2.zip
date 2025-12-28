from flask import Flask, render_template, jsonify, request, Response
from flask_socketio import SocketIO, emit
import threading
import time
import json
import os
from datetime import datetime
from collections import defaultdict, Counter
import socket
import subprocess
from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP

app = Flask(__name__)
app.config['SECRET_KEY'] = 'network-monitor-secret-key'
socketio = SocketIO(app, cors_allowed_origins="*")

# Глобал хувьсагч
captured_packets = []
capture_thread = None
capture_running = False
packet_count = 0
interface = None

# ==================== ЭМЗЭГ БАЙДЛЫН ТОХИРУУЛГА ====================

# Улаан жагсаалт (Threat Intelligence)
THREAT_IPS = {
    '10.0.0.1': {'type': 'malware', 'severity': 'high', 'description': 'Малвар тархагч сервер'},
    '192.168.0.100': {'type': 'scanner', 'severity': 'medium', 'description': 'Порт сканер'},
    '8.8.8.8': {'type': 'dns', 'severity': 'low', 'description': 'Google DNS'},
    '1.1.1.1': {'type': 'dns', 'severity': 'low', 'description': 'Cloudflare DNS'},
    '255.255.255.255': {'type': 'broadcast', 'severity': 'medium', 'description': 'Бүх сүлжээнд broadcast'},
}

# Мэдэгдэхгүй IP (жишээ)
SUSPICIOUS_PATTERNS = [
    {'ip_prefix': '192.168.0.', 'description': 'Дотоод сүлжээний сканер'},
    {'ip_prefix': '10.10.', 'description': 'Внутрисетевой сканер'},
]

# IP хаягын ангилал
IP_CATEGORIES = {
    'private': ['10.', '172.16.', '172.17.', '172.18.', '172.19.', '172.20.', 
                '172.21.', '172.22.', '172.23.', '172.24.', '172.25.', '172.26.',
                '172.27.', '172.28.', '172.29.', '172.30.', '172.31.', '192.168.'],
    'multicast': ['224.', '225.', '226.', '227.', '228.', '229.', '230.', 
                  '231.', '232.', '233.', '234.', '235.', '236.', '237.', 
                  '238.', '239.'],
    'loopback': ['127.'],
    'reserved': ['169.254.', '0.', '255.']
}

# Аюултай портууд
DANGEROUS_PORTS = {
    21: 'FTP (Unsecure)',
    23: 'Telnet (Unsecure)',
    25: 'SMTP (Spam)',
    135: 'Windows RPC',
    139: 'NetBIOS',
    445: 'SMB (EternalBlue)',
    1433: 'MSSQL',
    3306: 'MySQL',
    3389: 'RDP',
    5900: 'VNC',
    8080: 'HTTP Proxy',
}

# ==================== ЭМЗЭГ БАЙДЛЫН ШИНЖИЛГЭЭ ====================

class ThreatDetector:
    def __init__(self):
        self.threat_cache = {}
        self.suspicious_activities = []
        self.port_scan_history = defaultdict(set)
        self.ip_activity_count = defaultdict(int)
        
    def check_ip_threat(self, ip_address):
        """IP хаягны аюулын түвшинг тодорхойлох"""
        
        # Улаан жагсаалтаас шалгах
        if ip_address in THREAT_IPS:
            return THREAT_IPS[ip_address]
        
        # IP ангиллаар шалгах
        ip_info = self._classify_ip(ip_address)
        
        # Сэжигтэй загвараар шалгах
        for pattern in SUSPICIOUS_PATTERNS:
            if ip_address.startswith(pattern['ip_prefix']):
                return {
                    'type': 'suspicious_pattern',
                    'severity': 'medium',
                    'description': pattern['description']
                }
        
        return ip_info
    
    def _classify_ip(self, ip_address):
        """IP хаягийг ангилах"""
        
        # Private IP
        for prefix in IP_CATEGORIES['private']:
            if ip_address.startswith(prefix):
                return {'type': 'private', 'severity': 'info', 'description': 'Дотоод сүлжээний IP'}
        
        # Multicast IP
        for prefix in IP_CATEGORIES['multicast']:
            if ip_address.startswith(prefix):
                return {'type': 'multicast', 'severity': 'low', 'description': 'Multicast IP'}
        
        # Loopback
        for prefix in IP_CATEGORIES['loopback']:
            if ip_address.startswith(prefix):
                return {'type': 'loopback', 'severity': 'info', 'description': 'Loopback IP'}
        
        # Reserved IP
        for prefix in IP_CATEGORIES['reserved']:
            if ip_address.startswith(prefix):
                return {'type': 'reserved', 'severity': 'warning', 'description': 'Reserved IP'}
        
        # Гадаад IP
        return {'type': 'public', 'severity': 'info', 'description': 'Гадаад IP'}
    
    def check_port_threat(self, port):
        """Портын аюулын түвшинг тодорхойлох"""
        if port in DANGEROUS_PORTS:
            return {
                'port': port,
                'severity': 'medium',
                'description': DANGEROUS_PORTS[port],
                'risk': 'Аюултай порт нээгдсэн'
            }
        
        # Well-known портууд
        if port <= 1024:
            return {'port': port, 'severity': 'low', 'description': 'Well-known порт'}
        
        return {'port': port, 'severity': 'info', 'description': 'Динамик порт'}
    
    def detect_port_scan(self, src_ip, dst_port):
        """Порт сканинг илрүүлэх"""
        self.port_scan_history[src_ip].add(dst_port)
        
        # Хэрэв нэг IP олон порт руу хандаж байвал
        if len(self.port_scan_history[src_ip]) > 10:
            # Сканинг илрүүлсэн
            scan_info = {
                'type': 'port_scan',
                'ip': src_ip,
                'ports_count': len(self.port_scan_history[src_ip]),
                'ports': list(self.port_scan_history[src_ip])[:10],
                'severity': 'high',
                'timestamp': datetime.now().isoformat(),
                'message': f'Порт сканинг илэрлээ: {src_ip} {len(self.port_scan_history[src_ip])} порт сканинг хийсэн'
            }
            
            # Дахин илрүүлэхгүйн тулд түр зуур хадгалах
            self.suspicious_activities.append(scan_info)
            
            # Хэт олон үйлдэл бол түүх цэвэрлэх
            if len(self.suspicious_activities) > 100:
                self.suspicious_activities = self.suspicious_activities[-100:]
            
            return scan_info
        
        return None
    
    def detect_dos_pattern(self, src_ip, packet_size):
        """DoS загвар илрүүлэх"""
        self.ip_activity_count[src_ip] += 1
        
        # Хэт олон пакет илгээж байвал
        if self.ip_activity_count[src_ip] > 100:
            dos_info = {
                'type': 'dos_attempt',
                'ip': src_ip,
                'packet_count': self.ip_activity_count[src_ip],
                'severity': 'high',
                'timestamp': datetime.now().isoformat(),
                'message': f'DoS оролдлого: {src_ip} {self.ip_activity_count[src_ip]} пакет илгээсэн'
            }
            
            self.suspicious_activities.append(dos_info)
            return dos_info
        
        return None
    
    def analyze_packet_threats(self, packet_info):
        """Пакетын аюулыг шинжлэх"""
        threats = []
        
        # Source IP шалгах
        src_ip = packet_info.get('src_ip')
        if src_ip:
            ip_threat = self.check_ip_threat(src_ip)
            if ip_threat['severity'] in ['high', 'medium']:
                threats.append({
                    'type': 'suspicious_source_ip',
                    'ip': src_ip,
                    'threat_info': ip_threat,
                    'severity': ip_threat['severity']
                })
            
            # Port scan илрүүлэх
            dst_port = packet_info.get('dst_port')
            if dst_port:
                scan_result = self.detect_port_scan(src_ip, dst_port)
                if scan_result:
                    threats.append(scan_result)
            
            # DoS илрүүлэх
            dos_result = self.detect_dos_pattern(src_ip, packet_info.get('size', 0))
            if dos_result:
                threats.append(dos_result)
        
        # Destination IP шалгах
        dst_ip = packet_info.get('dst_ip')
        if dst_ip:
            ip_threat = self.check_ip_threat(dst_ip)
            if ip_threat['severity'] in ['high', 'medium']:
                threats.append({
                    'type': 'suspicious_destination_ip',
                    'ip': dst_ip,
                    'threat_info': ip_threat,
                    'severity': ip_threat['severity']
                })
        
        # Port threat шалгах
        dst_port = packet_info.get('dst_port')
        if dst_port:
            port_threat = self.check_port_threat(dst_port)
            if port_threat['severity'] in ['medium', 'high']:
                threats.append({
                    'type': 'dangerous_port',
                    'port': dst_port,
                    'threat_info': port_threat,
                    'severity': port_threat['severity']
                })
        
        return threats
    
    def get_recent_threats(self, limit=20):
        """Сүүлийн аюултай үйлдлүүд"""
        return self.suspicious_activities[-limit:]
    
    def get_threat_summary(self):
        """Аюулын нийт шинжилгээ"""
        threat_counts = Counter()
        for activity in self.suspicious_activities:
            threat_counts[activity.get('type', 'unknown')] += 1
        
        high_risk = sum(1 for a in self.suspicious_activities if a.get('severity') == 'high')
        medium_risk = sum(1 for a in self.suspicious_activities if a.get('severity') == 'medium')
        
        return {
            'total_threats': len(self.suspicious_activities),
            'high_risk': high_risk,
            'medium_risk': medium_risk,
            'threat_types': dict(threat_counts),
            'suspicious_ips_count': len(self.port_scan_history)
        }

# Threat detector объект үүсгэх
threat_detector = ThreatDetector()

# ==================== ҮНДСЭН ROUTES ====================

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html')

@app.route('/capture')
def capture():
    return render_template('capture.html')

@app.route('/analysis')
def analysis():
    return render_template('analysis.html')

@app.route('/threats')
def threats_dashboard():
    """Аюултай үйлдлүүдийн самбар"""
    return render_template('threats.html')

# ==================== ЭМЗЭГ БАЙДЛЫН API ====================

@app.route('/api/threats/summary')
def get_threat_summary():
    """Аюулын нийт шинжилгээ"""
    summary = threat_detector.get_threat_summary()
    summary.update({
        'total_packets': len(captured_packets),
        'timestamp': datetime.now().isoformat()
    })
    return jsonify(summary)

@app.route('/api/threats/recent')
def get_recent_threats():
    """Сүүлийн аюултай үйлдлүүд"""
    threats = threat_detector.get_recent_threats(20)
    return jsonify(threats)

@app.route('/api/threats/ip/<ip_address>')
def check_ip_address(ip_address):
    """Тодорхой IP хаяг шалгах"""
    try:
        ip_info = threat_detector.check_ip_threat(ip_address)
        
        # Энэ IP-тэй холбоотой пакетууд
        related_packets = []
        for packet in captured_packets[-100:]:
            if packet.get('src_ip') == ip_address or packet.get('dst_ip') == ip_address:
                related_packets.append({
                    'timestamp': packet.get('timestamp'),
                    'protocol': packet.get('protocol'),
                    'src_port': packet.get('src_port'),
                    'dst_port': packet.get('dst_port'),
                    'size': packet.get('size'),
                    'threat_level': packet.get('threat_level', 'safe')
                })
        
        # Портын сканинг түүх
        port_scan_info = []
        if ip_address in threat_detector.port_scan_history:
            port_scan_info = list(threat_detector.port_scan_history[ip_address])
        
        return jsonify({
            'ip': ip_address,
            'threat_info': ip_info,
            'related_packets': related_packets[:10],
            'packet_count': len(related_packets),
            'port_scan_ports': port_scan_info[:20],
            'activity_count': threat_detector.ip_activity_count.get(ip_address, 0)
        })
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/threats/port/<int:port>')
def check_port_threat(port):
    """Портын аюулыг шалгах"""
    threat_info = threat_detector.check_port_threat(port)
    
    # Энэ порттой холбоотой пакетууд
    related_packets = []
    for packet in captured_packets[-100:]:
        if packet.get('dst_port') == port or packet.get('src_port') == port:
            related_packets.append({
                'timestamp': packet.get('timestamp'),
                'src_ip': packet.get('src_ip'),
                'dst_ip': packet.get('dst_ip'),
                'protocol': packet.get('protocol'),
                'threat_level': packet.get('threat_level', 'safe')
            })
    
    return jsonify({
        'port': port,
        'threat_info': threat_info,
        'related_packets': related_packets[:10],
        'packet_count': len(related_packets)
    })

@app.route('/api/threats/top_suspicious')
def get_top_suspicious_ips():
    """Хамгийн сэжигтэй IP хаягууд"""
    suspicious_ips = []
    
    for ip, ports in threat_detector.port_scan_history.items():
        if len(ports) > 5:  # 5-аас дээш порт сканинг хийсэн
            ip_info = threat_detector.check_ip_threat(ip)
            suspicious_ips.append({
                'ip': ip,
                'ports_scanned': len(ports),
                'severity': 'high' if len(ports) > 20 else 'medium',
                'threat_info': ip_info,
                'activity_count': threat_detector.ip_activity_count.get(ip, 0)
            })
    
    # Эрэмбэлэх
    suspicious_ips.sort(key=lambda x: x['ports_scanned'], reverse=True)
    
    return jsonify(suspicious_ips[:15])

@app.route('/api/threats/clear', methods=['POST'])
def clear_threats():
    """Аюулын түүхийг цэвэрлэх"""
    threat_detector.suspicious_activities = []
    threat_detector.port_scan_history.clear()
    threat_detector.ip_activity_count.clear()
    
    # Пакетуудын threat level цэвэрлэх
    for packet in captured_packets:
        if 'threat_level' in packet:
            packet['threat_level'] = 'safe'
            packet['threat_color'] = '#cccccc'
    
    return jsonify({'status': 'success', 'message': 'Аюулын түүх цэвэрлэгдлээ'})

# ==================== СИСТЕМИЙН МЭДЭЭЛЭЛ API ====================

@app.route('/api/system/info')
def get_system_info():
    info = {
        'hostname': socket.gethostname(),
        'os': os.name,
        'cpu_percent': 25.5,
        'memory_percent': 45.3,
        'timestamp': datetime.now().isoformat()
    }
    return jsonify(info)

def get_available_interfaces():
    """Боломжит интерфэйсүүдийг олж авах"""
    try:
        # Windows-д зориулсан интерфэйс олох
        if os.name == 'nt':  # Windows
            result = subprocess.run(['ipconfig'], capture_output=True, text=True)
            lines = result.stdout.split('\n')
            interfaces = []
            
            for line in lines:
                if 'adapter' in line.lower() and ':' in line:
                    iface_name = line.split(':')[0].strip()
                    if iface_name and iface_name not in interfaces:
                        interfaces.append(iface_name)
            
            if interfaces:
                return interfaces
            else:
                return ['Wi-Fi', 'Ethernet', 'Local Area Connection']
        else:  # Linux/Mac
            result = subprocess.run(['ifconfig'], capture_output=True, text=True)
            lines = result.stdout.split('\n')
            interfaces = []
            current_iface = None
            
            for line in lines:
                if not line.startswith(' ') and not line.startswith('\t') and line.strip() and ':' in line:
                    iface_name = line.split(':')[0].strip()
                    if iface_name and iface_name != 'lo':
                        interfaces.append(iface_name)
            
            if interfaces:
                return interfaces
            else:
                return ['eth0', 'wlan0']
    except:
        return ['eth0', 'wlan0']

@app.route('/api/network/interfaces')
def get_network_interfaces():
    interfaces = []
    try:
        # Боломжит интерфэйсүүдийг олох
        iface_names = get_available_interfaces()
        
        for iface_name in iface_names:
            # Интерфэйсийн IP хаягийг олох
            ipv4 = 'N/A'
            mac = 'N/A'
            status = 'UNKNOWN'
            
            try:
                if os.name == 'nt':  # Windows
                    # Windows дээр зөвхөн нэр олгох
                    ipv4 = socket.gethostbyname(socket.gethostname())
                else:  # Linux/Mac
                    # ifconfig ашиглан IP хаяг олох
                    result = subprocess.run(['ifconfig', iface_name], capture_output=True, text=True)
                    for line in result.stdout.split('\n'):
                        if 'inet ' in line and 'inet6' not in line:
                            parts = line.strip().split()
                            for i, part in enumerate(parts):
                                if part == 'inet':
                                    ipv4 = parts[i+1]
                                    break
            except:
                ipv4 = 'N/A'
            
            interfaces.append({
                'name': iface_name,
                'ipv4': ipv4,
                'mac': mac,
                'status': status
            })
    except Exception as e:
        print(f"Интерфэйс авах алдаа: {e}")
        interfaces = [
            {'name': 'Wi-Fi', 'ipv4': 'N/A', 'mac': 'N/A', 'status': 'UNKNOWN'},
            {'name': 'Ethernet', 'ipv4': 'N/A', 'mac': 'N/A', 'status': 'UNKNOWN'}
        ]
    
    return jsonify(interfaces)

@app.route('/api/network/connections')
def get_network_connections():
    """Идэвхтэй сүлжээний холболтууд"""
    connections = []
    try:
        # Windows дээр netstat ашиглан холболтуудыг харах
        if os.name == 'nt':
            result = subprocess.run(['netstat', '-an'], capture_output=True, text=True)
            lines = result.stdout.split('\n')
            
            for line in lines:
                if 'ESTABLISHED' in line and 'TCP' in line:
                    parts = line.strip().split()
                    if len(parts) >= 5:
                        local_addr = parts[1] if len(parts) > 1 else 'N/A'
                        remote_addr = parts[2] if len(parts) > 2 else 'N/A'
                        
                        connections.append({
                            'local_addr': local_addr,
                            'remote_addr': remote_addr,
                            'status': 'ESTABLISHED',
                            'pid': 'N/A'
                        })
    except:
        pass
    
    return jsonify(connections[:20])

# ==================== ПАКЕТ БАРИХ API ====================

@app.route('/api/capture/start', methods=['POST'])
def start_capture():
    global capture_thread, capture_running, interface
    
    data = request.json
    requested_interface = data.get('interface', 'Wi-Fi')
    
    interface = requested_interface
    
    if capture_running:
        return jsonify({'status': 'error', 'message': 'Аль хэдийн баригдаж байна'})
    
    capture_running = True
    
    # Барих thread эхлүүлэх
    capture_thread = threading.Thread(target=capture_packets, args=(interface,))
    capture_thread.daemon = True
    capture_thread.start()
    
    return jsonify({'status': 'success', 'message': f'{interface} дээр баригдаж эхлэв'})

@app.route('/api/capture/stop', methods=['POST'])
def stop_capture():
    global capture_running
    
    capture_running = False
    time.sleep(1)
    
    return jsonify({'status': 'success', 'message': 'Барих зогссон', 'packet_count': packet_count})

@app.route('/api/capture/packets')
def get_captured_packets():
    # Аюултай пакетуудыг улайлгах
    highlighted_packets = []
    for packet in captured_packets[-50:]:
        packet_copy = packet.copy()
        
        # Threat level-ээр өнгө тодруулах
        threat_level = packet_copy.get('threat_level', 'safe')
        if threat_level == 'high':
            packet_copy['row_color'] = '#ffcccc'  # Цайвар улаан
            packet_copy['text_color'] = '#cc0000'  # Улаан
        elif threat_level == 'medium':
            packet_copy['row_color'] = '#fff3cd'  # Цайвар шар
            packet_copy['text_color'] = '#856404'  # Хүрэн шар
        elif threat_level == 'low':
            packet_copy['row_color'] = '#d4edda'  # Цайвар ногоон
            packet_copy['text_color'] = '#155724'  # Ногоон
        
        highlighted_packets.append(packet_copy)
    
    return jsonify(highlighted_packets)

@app.route('/api/capture/stats')
def get_capture_stats():
    stats = {
        'packet_count': packet_count,
        'capture_running': capture_running,
        'interface': interface or 'N/A',
        'timestamp': datetime.now().isoformat()
    }
    return jsonify(stats)

@app.route('/api/capture/clear', methods=['POST'])
def clear_captured_packets():
    global captured_packets, packet_count
    captured_packets = []
    packet_count = 0
    return jsonify({'status': 'success', 'message': 'Бүх пакет цэвэрлэгдлээ'})

# ==================== ПАКЕТ БАРИХ ФУНКЦ ====================

def packet_handler(packet):
    global packet_count, captured_packets
    
    if not capture_running:
        return
    
    packet_info = analyze_packet(packet)
    
    # Аюулын шинжилгээ хийх
    threats = threat_detector.analyze_packet_threats(packet_info)
    
    # Threat level тодорхойлох
    if threats:
        packet_info['threats'] = threats
        
        # Хамгийн өндөр threat level олох
        max_severity = 'safe'
        for threat in threats:
            if threat.get('severity') == 'high':
                max_severity = 'high'
                break
            elif threat.get('severity') == 'medium' and max_severity != 'high':
                max_severity = 'medium'
            elif threat.get('severity') == 'low' and max_severity == 'safe':
                max_severity = 'low'
        
        packet_info['threat_level'] = max_severity
        
        # Threat level-ээр өнгө тодруулах
        if max_severity == 'high':
            packet_info['threat_color'] = '#ff4444'  # Улаан
        elif max_severity == 'medium':
            packet_info['threat_color'] = '#ffaa00'  # Улбар шар
        elif max_severity == 'low':
            packet_info['threat_color'] = '#44ff44'  # Ногоон
    else:
        packet_info['threat_level'] = 'safe'
        packet_info['threat_color'] = '#cccccc'  # Саарал
    
    captured_packets.append(packet_info)
    packet_count += 1
    
    # WebSocket-аар шинэ пакет илгээх (threat level-тэй)
    socketio.emit('new_packet', packet_info)
    
    # Хэрэв аюултай бол нэмэлт alert илгээх
    if packet_info['threat_level'] in ['high', 'medium']:
        socketio.emit('threat_alert', {
            'packet': packet_info,
            'threats': threats,
            'timestamp': datetime.now().isoformat()
        })
    
    if len(captured_packets) > 1000:
        captured_packets.pop(0)

def capture_packets(interface='Wi-Fi'):
    try:
        print(f"[*] {interface} дээр пакет баригдаж эхлэв...")
        
        # Windows дээр interface-ийг тохируулах
        if os.name == 'nt':
            # Windows дээр Scapy ашиглах
            sniff(prn=packet_handler, store=0, stop_filter=lambda x: not capture_running)
        else:
            # Linux/Mac дээр
            sniff(iface=interface, prn=packet_handler, store=0, stop_filter=lambda x: not capture_running)
            
    except Exception as e:
        print(f"[!] Барих алдаа: {e}")
        socketio.emit('capture_error', {'error': str(e)})

def analyze_packet(packet):
    packet_info = {
        'timestamp': datetime.now().isoformat(),
        'size': len(packet),
        'summary': packet.summary(),
        'hex': packet.hexdump() if hasattr(packet, 'hexdump') else '',
        'protocols': []
    }
    
    # Ethernet layer
    if Ether in packet:
        packet_info['src_mac'] = packet[Ether].src
        packet_info['dst_mac'] = packet[Ether].dst
        packet_info['protocols'].append('Ethernet')
    
    # IP layer
    if IP in packet:
        packet_info['src_ip'] = packet[IP].src
        packet_info['dst_ip'] = packet[IP].dst
        packet_info['protocols'].append('IP')
        packet_info['ttl'] = packet[IP].ttl
    
    # TCP layer
    if TCP in packet:
        packet_info['src_port'] = packet[TCP].sport
        packet_info['dst_port'] = packet[TCP].dport
        packet_info['protocol'] = 'TCP'
        packet_info['protocols'].append('TCP')
        packet_info['flags'] = str(packet[TCP].flags)
    
    # UDP layer
    elif UDP in packet:
        packet_info['src_port'] = packet[UDP].sport
        packet_info['dst_port'] = packet[UDP].dport
        packet_info['protocol'] = 'UDP'
        packet_info['protocols'].append('UDP')
    
    # ICMP layer
    elif ICMP in packet:
        packet_info['protocol'] = 'ICMP'
        packet_info['protocols'].append('ICMP')
        packet_info['icmp_type'] = packet[ICMP].type
    
    # ARP layer
    elif ARP in packet:
        packet_info['protocol'] = 'ARP'
        packet_info['protocols'].append('ARP')
        packet_info['operation'] = 'request' if packet[ARP].op == 1 else 'reply'
    
    # Протоколын жагсаалтыг нэгтгэх
    packet_info['protocol_list'] = ' → '.join(packet_info['protocols'])
    
    return packet_info

# ==================== ШИНЖИЛГЭЭ API ====================

@app.route('/api/analysis/protocols')
def get_protocol_analysis():
    if not captured_packets:
        return jsonify({})
    
    protocol_count = Counter()
    for packet in captured_packets:
        protocol = packet.get('protocol', 'Unknown')
        protocol_count[protocol] += 1
    
    return jsonify(dict(protocol_count))

@app.route('/api/analysis/top_talkers')
def get_top_talkers():
    if not captured_packets:
        return jsonify({})
    
    ip_traffic = defaultdict(int)
    for packet in captured_packets:
        src = packet.get('src_ip', '')
        dst = packet.get('dst_ip', '')
        size = packet.get('size', 0)
        
        if src:
            ip_traffic[src] += size
        if dst:
            ip_traffic[dst] += size
    
    top_talkers = dict(sorted(ip_traffic.items(), key=lambda x: x[1], reverse=True)[:10])
    
    # Threat level нэмэх
    result = []
    for ip, traffic in top_talkers.items():
        ip_info = threat_detector.check_ip_threat(ip)
        result.append({
            'ip': ip,
            'traffic': traffic,
            'threat_level': ip_info['severity'],
            'description': ip_info['description']
        })
    
    return jsonify(result)

@app.route('/api/analysis/summary')
def get_analysis_summary():
    if not captured_packets:
        return jsonify({
            'total_packets': 0,
            'total_bytes': 0,
            'avg_packet_size': 0,
            'threat_packets': 0
        })
    
    total_packets = len(captured_packets)
    total_bytes = sum(p.get('size', 0) for p in captured_packets)
    avg_size = total_bytes / total_packets if total_packets > 0 else 0
    
    # Threat packet тоолох
    threat_packets = sum(1 for p in captured_packets if p.get('threat_level') in ['high', 'medium'])
    
    return jsonify({
        'total_packets': total_packets,
        'total_bytes': total_bytes,
        'avg_packet_size': round(avg_size, 2),
        'threat_packets': threat_packets,
        'threat_percentage': round((threat_packets / total_packets * 100), 2) if total_packets > 0 else 0
    })

# ==================== WebSocket ====================

@socketio.on('connect')
def handle_connect():
    print('Client connected')
    emit('connection_status', {'status': 'connected'})

@socketio.on('disconnect')
def handle_disconnect():
    print('Client disconnected')

# ==================== MAIN ====================

if __name__ == '__main__':
    print("=" * 60)
    print("🚀 СҮЛЖЭЭНИЙ МОНИТОР - ЭМЗЭГ БАЙДЛЫН ИЛРҮҮЛЭЛТ")
    print("=" * 60)
    print("📍 НҮҮР ХУУДАС: http://localhost:5001/")
    print("📊 ХЯНАХ САМБАР: http://localhost:5001/dashboard")
    print("🎯 ПАКЕТ БАРИХ: http://localhost:5001/capture")
    print("🔍 ШИНЖИЛГЭЭ: http://localhost:5001/analysis")
    print("⚠️  АЮУЛЫН САМБАР: http://localhost:5001/threats")
    print("=" * 60)
    
    # Интерфэйсүүдийг шалгах
    print("\n🔍 Интерфэйсүүдийг шалгаж байна...")
    try:
        interfaces = get_available_interfaces()
        print(f"Олдсон интерфэйсүүд: {interfaces}")
    except Exception as e:
        print(f"Интерфэйс шалгахад алдаа: {e}")
    
    socketio.run(app, host='0.0.0.0', port=5001, debug=True, allow_unsafe_werkzeug=True)