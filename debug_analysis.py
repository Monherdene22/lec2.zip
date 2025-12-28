# debug_analysis.py
import json

# Жишээ пакет үүсгэх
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
    }
]

# Шинжилгээ хийх
print("Пакетуудын тоо:", len(sample_packets))
print("Эхний пакет:", sample_packets[0])

# Протоколын шинжилгээ
protocol_count = {}
for packet in sample_packets:
    protocol = packet.get('protocol', 'Unknown')
    if protocol in protocol_count:
        protocol_count[protocol] += 1
    else:
        protocol_count[protocol] = 1

print("Протоколын тархалт:", protocol_count)

# JSON болгох
try:
    result = json.dumps(protocol_count)
    print("JSON үр дүн:", result)
except Exception as e:
    print("JSON алдаа:", e)