"""Dedup (SHA-256 fingerprint) and EXIF stripping for JPEG payloads."""

import uuid


def _bucket(http, base_url, headers):
    name = f"de-{uuid.uuid4().hex[:8]}"
    http.put(f"{base_url}/v1/buckets/{name}", headers=headers, timeout=10)
    return name


def test_identical_payloads_share_etag(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    payload = b"the quick brown fox jumps over the lazy dog" * 10
    a = http.put(
        f"{base_url}/v1/objects/{bucket}/copy-a",
        headers=auth_headers,
        data=payload,
        timeout=10,
    )
    b = http.put(
        f"{base_url}/v1/objects/{bucket}/copy-b",
        headers=auth_headers,
        data=payload,
        timeout=10,
    )
    assert a.headers["ETag"] == b.headers["ETag"]
    # The PUT result body indicates whether the second hit dedup.
    assert b.json().get("deduped") is True


def _jpeg_with_exif() -> bytes:
    buf = bytearray([0xFF, 0xD8])
    # APP1 Exif — length=16, marker "Exif\\0\\0", followed by tiff header.
    buf += bytes([0xFF, 0xE1, 0x00, 0x10])
    buf += b"Exif\x00\x00"
    buf += bytes([0x49, 0x49, 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00])
    # APP0 JFIF.
    buf += bytes([0xFF, 0xE0, 0x00, 0x10])
    buf += b"JFIF\x00"
    buf += bytes([0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00])
    # EOI.
    buf += bytes([0xFF, 0xD9])
    return bytes(buf)


def _jpeg_without_exif() -> bytes:
    buf = bytearray([0xFF, 0xD8])
    buf += bytes([0xFF, 0xE0, 0x00, 0x10])
    buf += b"JFIF\x00"
    buf += bytes([0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00])
    buf += bytes([0xFF, 0xD9])
    return bytes(buf)


def test_jpeg_exif_strip_yields_same_etag_as_clean(http, base_url, auth_headers):
    bucket = _bucket(http, base_url, auth_headers)
    headers = {**auth_headers, "Content-Type": "image/jpeg"}
    with_exif = http.put(
        f"{base_url}/v1/objects/{bucket}/with-exif.jpg",
        headers=headers,
        data=_jpeg_with_exif(),
        timeout=10,
    )
    clean = http.put(
        f"{base_url}/v1/objects/{bucket}/clean.jpg",
        headers=headers,
        data=_jpeg_without_exif(),
        timeout=10,
    )
    assert with_exif.headers["ETag"] == clean.headers["ETag"], \
        "EXIF strip should make the digests match"
