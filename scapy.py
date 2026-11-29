import argparse
import socket
import random
import time
import gzip
import re
from urllib.parse import urlparse
from scapy.layers.inet import IP, TCP
from scapy.sendrecv import sr1, send
from scapy.all import sniff, wrpcap, rdpcap
from scapy.sessions import TCPSession


def resolve_hostname(hostname):
    """Разрешает доменное имя в IP-адрес."""
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror as e:
        print(f"Ошибка разрешения доменного имени '{hostname}': {e}")
        return None


def parse_url(url_arg):
    """Парсит URL и извлекает hostname, path и scheme."""
    if not url_arg.startswith('http://') and not url_arg.startswith('https://'):
        url_arg = 'http://' + url_arg

    try:
        parsed = urlparse(url_arg)
        hostname = parsed.hostname
        path = parsed.path if parsed.path else '/'
        scheme = parsed.scheme or 'http'
        return hostname, path, scheme
    except Exception as e:
        print(f"Ошибка парсинга URL: {e}")
        return None, None, None


def send_http_request(hostname, path, custom_request=None):
    """Отправляет HTTP-запрос через Scapy."""
    dest_ip = resolve_hostname(hostname)
    if not dest_ip:
        return None

    port = 80
    client_sport = random.randint(1025, 65500)

    if custom_request:
        http_request_str = custom_request
    else:
        http_request_str = f'GET {path} HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n'

    syn = IP(dst=dest_ip) / TCP(sport=client_sport, dport=port, flags='S')
    syn_ack = sr1(syn, timeout=5, verbose=False)

    if not syn_ack or not syn_ack.haslayer(TCP) or syn_ack[TCP].flags != 0x12:
        print(f"Не удалось установить соединение с {hostname}")
        return None

    client_seq = syn_ack[TCP].ack
    client_ack = syn_ack[TCP].seq + 1
    ack_packet = IP(dst=dest_ip) / TCP(
        sport=client_sport,
        dport=port,
        seq=client_seq,
        ack=client_ack,
        flags='A'
    )
    send(ack_packet, verbose=False)

    time.sleep(0.1)

    http_request = IP(dst=dest_ip) / TCP(
        sport=client_sport,
        dport=port,
        seq=client_seq,
        ack=client_ack,
        flags='PA'
    ) / http_request_str

    send(http_request, verbose=False)

    return dest_ip, port, client_sport


def capture_traffic(hostname, timeout=30, output_file=None, port=80):
    """
    Перехватывает HTTP-трафик для указанного хоста.
    port по умолчанию 80; для локального Gruyere укажите 8008.
    """
    dest_ip = resolve_hostname(hostname)
    if not dest_ip:
        return None

    print(f"Начало перехвата трафика для {hostname} "
          f"({dest_ip}), порт {port}...")

    bpf_filter = f"tcp port {port} and host {dest_ip}"

    try:
        packets = sniff(filter=bpf_filter, timeout=timeout, store=True)
        print(f"Перехвачено пакетов: {len(packets)}")
    except Exception as e:
        print(f"Ошибка при захвате: {e}")
        return None

    if output_file and packets:
        wrpcap(output_file, packets)
        print(f"Трафик сохранен в {output_file}")

    return packets


def _extract_http_messages(packets):
    """
    Разбирает собранные TCP-сессии на отдельные HTTP-сообщения.
    Возвращает список словарей: {direction, raw, headers, body, is_request}.
    direction: 'req' — от клиента, 'resp' — от сервера.
    """
    messages = []
    for pkt in packets:
        if not pkt.haslayer('Raw'):
            continue
        raw = bytes(pkt['Raw'].load)
        text = raw.decode('utf-8', errors='ignore')

        is_request = text.startswith(('GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD '))
        is_response = text.startswith('HTTP/')

        if not (is_request or is_response):
            continue

        # Разделяем заголовки и тело
        if b'\r\n\r\n' in raw:
            header_bytes, body = raw.split(b'\r\n\r\n', 1)
        else:
            header_bytes, body = raw, b''

        headers = header_bytes.decode('utf-8', errors='ignore')

        # Определяем Content-Encoding и при необходимости распаковываем
        content_encoding = ''
        if 'content-encoding:' in headers.lower():
            m = re.search(r'Content-Encoding:\s*(\S+)', headers, re.IGNORECASE)
            if m:
                content_encoding = m.group(1).lower()

        if content_encoding == 'gzip' and body:
            try:
                body = gzip.decompress(body)
            except Exception as e:
                print(f"[!] Не удалось распаковать gzip-тело: {e}")

        messages.append({
            'direction': 'req' if is_request else 'resp',
            'raw': raw,
            'headers': headers,
            'body': body,
            'is_request': is_request,
            'content_encoding': content_encoding,
        })
    return messages


def analyze_packets(packets, show_limit=3):
    """Анализ перехваченных пакетов: запросы/ответы, 
    параметры, gzip, XSS-признаки.
    """
    if not packets:
        print("Нет пакетов для анализа")
        return

    messages = _extract_http_messages(packets)
    if not messages:
        print("HTTP-сообщений не найдено")
        return

    requests = [m for m in messages if m['direction'] == 'req']
    responses = [m for m in messages if m['direction'] == 'resp']

    print(f"Найдено HTTP-запросов: {len(requests)}, "
          f"HTTP-ответов: {len(responses)}")

    # ---- Вывод первых нескольких HTTP-сообщений ----
    for i, m in enumerate(messages[:show_limit], 1):
        print(f"\n--- HTTP-сообщение {i} ({m['direction']}) ---")
        print(m['headers'][:400])
        if m['body']:
            try:
                body_text = m['body'].decode('utf-8', errors='ignore')
            except Exception:
                body_text = repr(m['body'])
            print(f"[тело, первые 300 символов, "
                  f"encoding={m['content_encoding'] or 'none'}]:")
            print(body_text[:300])

    # ---- Поиск XSS-признаков ----
    print("\n=== Поиск XSS-признаков ===")
    check_xss_payload(messages)


def check_xss_payload(messages):
    """
    Ищет признаки XSS в HTTP-сообщениях и пытается 
    сопоставить запрос с ответом,
    чтобы определить, отражается ли payload.
    """
    indicators = [
        b'<script', b'</script', b'alert(', b'onerror', b'onload',
        b'javascript:', b'<img', b'<svg', b'document.cookie',
    ]

    found_payloads = []  # список (payload_string, message_index)

    for idx, m in enumerate(messages):
        haystack = m['raw'].lower()
        matched = [ind.decode() for ind in indicators if ind in haystack]
        if not matched:
            continue

        print(f"\n[!] Сообщение #{idx} ({'ЗАПРОС' if m['is_request'] else 'ОТВЕТ'}) "
              f"содержит признаки: {', '.join(matched)}")

        if m['is_request']:
            first_line = m['headers'].split('\r\n', 1)[0]
            print(f"    Строка запроса: {first_line}")

            # Извлекаем параметры запроса
            if first_line.startswith('GET '):
                url_part = first_line.split(' ')[1]
                if '?' in url_part:
                    query = url_part.split('?', 1)[1]
                    print(f"    GET-параметры: {query}")
                    for pair in query.split('&'):
                        if '=' in pair:
                            k, v = pair.split('=', 1)
                            if any(ind.decode() in v.lower() for ind in indicators):
                                print(f"    -> payload в параметре '{k}' = {v}")
                                found_payloads.append(v)
                else:
                    print("    GET без параметров")

            elif first_line.startswith('POST '):
                if m['body']:
                    body_text = m['body'].decode('utf-8', errors='ignore')
                    print(f"    POST-тело: {body_text[:300]}")
                    for ind in indicators:
                        if ind.decode() in body_text.lower():
                            found_payloads.append(body_text)
                            break

        else:  # ответ
            # Пробуем понять, отражён ли payload в теле
            body_text = m['body'].decode('utf-8', errors='ignore').lower()
            for payload in found_payloads:
                # Отражение: payload из запроса присутствует в ответе
                if payload.lower() in body_text:
                    print(f"    -> payload ОТРАЖЁН в теле ответа: {payload[:80]}")
                    break
            # Проверяем, не экранирован ли payload (&lt;script&gt;)
            if '<script' not in body_text and '&lt;script' in body_text:
                print("    -> payload присутствует в ЭКРАНИРОВАННОМ "
                      "виде (&lt;script&gt;) — XSS не сработал")


def analyze_saved_traffic(pcap_file):
    """Анализирует сохраненный трафик из .pcap с 
    автоматической сборкой TCP-потока.
    """
    print(f"Анализ трафика из файла: {pcap_file}")

    # TCPSession собирает TCP-сегменты в единые HTTP-сообщения
    try:
        packets = sniff(offline=pcap_file, session=TCPSession)
    except Exception as e:
        print(f"[!] Не удалось использовать TCPSession ({e}), читаем как есть")
        packets = rdpcap(pcap_file)

    analyze_packets(packets)


def main():
    parser = argparse.ArgumentParser(
        description='Анализ XSS-уязвимостей с использованием Scapy',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
            Примеры использования:
            # Отправка HTTP-запроса
            python scapy.py --send google-gruyere.appspot.com/XXXXX

            # Перехват трафика (онлайн-версия, порт 80)
            python scapy.py --capture google-gruyere.appspot.com --timeout 60 --output traffic.pcap

            # Перехват локального Gruyere (порт 8008)
            python scapy.py --capture localhost --port 8008 --timeout 60 --output traffic.pcap

            # Анализ сохраненного трафика
            python scapy.py --analyze traffic.pcap
        """
    )

    parser.add_argument(
        '--send', metavar='URL', help='Отправить HTTP-запрос на указанный URL'
        )
    parser.add_argument(
        '--capture', metavar='HOSTNAME', help='Перехватить трафик для указанного хоста'
        )
    parser.add_argument(
        '--analyze', metavar='PCAP_FILE', help='Проанализировать сохраненный трафик из .pcap файла'
        )
    parser.add_argument(
        '--timeout', type=int, default=30, help='Таймаут перехвата в секундах (по умолчанию: 30)'
        )
    parser.add_argument(
        '--output', metavar='FILE', help='Имя файла для сохранения перехваченного трафика'
        )
    parser.add_argument(
        '--request', metavar='HTTP_REQUEST', help='Кастомный HTTP-запрос (для этапа 3)'
        )
    parser.add_argument(
        '--port', type=int, default=80, help='Порт HTTP-сервера (по умолчанию: 80, Gruyere локально: 8008)'
        )

    args = parser.parse_args()

    if not any([args.send, args.capture, args.analyze]):
        parser.print_help()
        return

    if args.send:
        hostname, path, scheme = parse_url(args.send)
        if not hostname:
            print("Ошибка: не удалось распарсить URL")
            return
        print(f"Отправка HTTP-запроса на {hostname}{path}")
        result = send_http_request(hostname, path, args.request)
        print("HTTP-запрос отправлен" if result else "Ошибка при отправке HTTP-запроса")

    if args.capture:
        packets = capture_traffic(args.capture, args.timeout, args.output, args.port)
        if packets:
            analyze_packets(packets)

    if args.analyze:
        analyze_saved_traffic(args.analyze)


if __name__ == '__main__':
    main()