"""Fail closed on personal/public IP addresses in published screenshots.

Rule (Cino, 2026-12-16): no published screenshot may contain his
personal/public IP - cino-ui and Yeager both. Crop or mask the Network
section before publish; this guard asserts it.

Scans text sources for a shot: sidecar JSON, sidecar ocr_text field,
and OCR of the PNG via tesseract when installed. App shots (sidecar
with an 'app' block) must have an OCR source - no OCR, no pass.
Documentation ranges, loopback and private LAN addresses are allowed.
Masked forms (113.161.x.x) are allowed; full addresses are not.
"""
import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

ALLOWED_NETS = [ipaddress.ip_network(n) for n in (
    '192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32',
    '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
    '::1/128', 'fe80::/10', 'fc00::/7',
)]
V4 = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
V6 = re.compile(r'\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*::[0-9a-fA-F]{1,4}\b'
                r'|\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b')


def find_public_ips(text):
    hits = []
    for pattern in (V4, V6):
        for match in pattern.finditer(text or ''):
            try:
                addr = ipaddress.ip_address(match.group(0))
            except ValueError:
                continue
            if not any(addr in net for net in ALLOWED_NETS):
                hits.append(addr)
    return hits


def mask(addr):
    text = str(addr)
    return text.split('.')[0] + '.x.x.x' if '.' in text else text.split(':')[0] + ':...'


def ocr_png(png):
    exe = shutil.which('tesseract')
    if not exe:
        return None
    out = subprocess.run([exe, str(png), 'stdout'], capture_output=True)
    return out.stdout.decode('utf-8', 'replace')


def check_shot_ips(png, meta):
    texts = [json.dumps(meta)]
    ocr = meta.get('ocr_text')
    if ocr:
        texts.append(ocr)
    else:
        ocr = ocr_png(png)
        if ocr:
            texts.append(ocr)
    if meta.get('app') is not None and not ocr:
        raise ValueError('app shot has no OCR source; IP guard cannot pass blind')
    for text in texts:
        hits = find_public_ips(text)
        if hits:
            raise ValueError('public IP in screenshot text: ' + ', '.join(mask(h) for h in hits))


def selftest():
    assert find_public_ips('IPv4 203.0.113.7 doc ok') == []
    assert find_public_ips('LAN 192.168.1.24 ok') == []
    assert find_public_ips('masked 113.161.x.x ok') == []
    assert find_public_ips('public 198.51.100.9 doc') == []
    bad4 = find_public_ips('IPv4 8.8.8.8')
    assert len(bad4) == 1, bad4
    bad6 = find_public_ips('IPv6 2001:4860:4860::8888')
    assert bad6, 'v6 not caught'
    try:
        check_shot_ips(Path('x.png'), {'app': {'name': 'yeager'},
                                       'ocr_text': 'Network IPv4 8.8.4.4'})
    except ValueError:
        pass
    else:
        raise AssertionError('negative fixture passed')
    try:
        check_shot_ips(Path('x.png'), {'app': {'name': 'yeager'}})
    except ValueError:
        pass
    else:
        raise AssertionError('blind app shot passed')
    print('PASS ip_guard selftest')
    return 0


if __name__ == '__main__':
    if '--selftest' in sys.argv:
        sys.exit(selftest())
    print(__doc__)
