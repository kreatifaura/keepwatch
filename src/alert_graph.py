"""Bounded, deterministic PNG trend charts for supplemental alerts."""

import math
import struct
import zlib

WIDTH = 640
HEIGHT = 320
MAX_POINTS = 121
MAX_PNG = 256 * 1024


def chunk(kind, data):
    return (struct.pack('>I', len(data)) + kind + data
            + struct.pack('>I', zlib.crc32(kind + data) & 0xffffffff))


def render(samples, metric, start, end, threshold=None):
    """Return a PNG or None when fewer than two valid observations exist."""
    if (not isinstance(samples, list) or len(samples) > MAX_POINTS
            or type(metric) is not str or len(metric) > 32
            or type(start) not in (int, float)
            or type(end) not in (int, float)
            or not math.isfinite(start) or not math.isfinite(end)
            or not 0 < end - start <= 3600):
        raise ValueError('Invalid chart input')
    if threshold is not None and (type(threshold) not in (int, float)
                                  or not math.isfinite(threshold)):
        raise ValueError('Invalid threshold')

    points = []
    previous = None
    for row in samples:
        if not isinstance(row, dict):
            raise ValueError('Invalid chart sample')
        t = row.get('time')
        values = row.get('values')
        if (type(t) not in (int, float) or not math.isfinite(t)
                or not isinstance(values, dict)
                or previous is not None and t <= previous):
            raise ValueError('Invalid chart sample')
        previous = t
        if not start <= t <= end:
            continue
        value = values.get(metric)
        valid = (not row.get('gap') and type(value) in (int, float)
                 and math.isfinite(value) and value >= 0)
        points.append((t, value if valid else None))
    valid = [value for _, value in points if value is not None]
    if len(valid) < 2:
        return None

    ceiling = max(valid + ([threshold] if threshold is not None else []) + [1])
    pixels = bytearray([255, 255, 255] * WIDTH * HEIGHT)

    def dot(x, y, color):
        if 0 <= x < WIDTH and 0 <= y < HEIGHT:
            offset = (y * WIDTH + x) * 3
            pixels[offset:offset + 3] = bytes(color)

    def line(a, b, color):
        x0, y0 = a
        x1, y1 = b
        steps = max(abs(x1 - x0), abs(y1 - y0), 1)
        for step in range(steps + 1):
            dot(round(x0 + (x1 - x0) * step / steps),
                round(y0 + (y1 - y0) * step / steps), color)

    left, right, top, bottom = 44, WIDTH - 18, 16, HEIGHT - 30
    for y in (top, (top + bottom) // 2, bottom):
        line((left, y), (right, y), (218, 224, 230))
    line((left, top), (left, bottom), (80, 92, 108))
    line((left, bottom), (right, bottom), (80, 92, 108))

    def coordinate(t, value):
        return (round(left + (t - start) / (end - start) * (right - left)),
                round(bottom - value / ceiling * (bottom - top)))

    if threshold is not None and threshold >= 0:
        y = coordinate(start, threshold)[1]
        for x in range(left, right + 1, 8):
            line((x, y), (min(x + 3, right), y), (207, 78, 69))

    previous_point = None
    for t, value in points:
        if value is None:
            previous_point = None
            continue
        current = coordinate(t, value)
        if previous_point is not None:
            line(previous_point, current, (33, 111, 184))
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                dot(current[0] + dx, current[1] + dy, (33, 111, 184))
        previous_point = current

    raw = b''.join(b'\0' + pixels[y * WIDTH * 3:(y + 1) * WIDTH * 3]
                   for y in range(HEIGHT))
    png = (b'\x89PNG\r\n\x1a\n'
           + chunk(b'IHDR', struct.pack('>IIBBBBB', WIDTH, HEIGHT, 8, 2, 0, 0, 0))
           + chunk(b'IDAT', zlib.compress(raw, 9))
           + chunk(b'IEND', b''))
    if len(png) > MAX_PNG:
        raise ValueError('Chart image too large')
    return png
