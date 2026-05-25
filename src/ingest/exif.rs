//! EXIF stripping for `image/jpeg` and `image/tiff`.
//!
//! For other content types the input is returned unchanged. Strippers
//! degrade gracefully — malformed headers or unexpected layouts cause
//! the original bytes to be returned rather than corrupting the upload.

/// Top-level dispatcher. Returns the (possibly rewritten) byte vector.
pub fn strip_exif(content_type: &str, bytes: &[u8]) -> Vec<u8> {
    match content_type.to_ascii_lowercase().as_str() {
        "image/jpeg" | "image/jpg" => strip_jpeg(bytes),
        "image/tiff" => strip_tiff(bytes),
        _ => bytes.to_vec(),
    }
}

// ---------------------------------------------------------------------------
// JPEG: walk segments and drop APP1/EXIF + APP1/XMP.
// ---------------------------------------------------------------------------

fn strip_jpeg(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return bytes.to_vec();
    }
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..2]); // SOI
    let mut i = 2usize;

    while i < bytes.len() {
        if bytes[i] != 0xFF {
            // Not a valid marker — append the rest and bail.
            out.extend_from_slice(&bytes[i..]);
            return out;
        }
        // 0xFF padding may repeat before the marker byte.
        let mut j = i + 1;
        while j < bytes.len() && bytes[j] == 0xFF {
            j += 1;
        }
        if j >= bytes.len() {
            out.extend_from_slice(&bytes[i..]);
            return out;
        }
        let marker = bytes[j];
        let header_end = j + 1;

        // Marker types without a length payload.
        let standalone = marker == 0xD8
            || marker == 0xD9
            || (0xD0..=0xD7).contains(&marker)
            || marker == 0x01;
        if standalone {
            out.extend_from_slice(&bytes[i..header_end]);
            i = header_end;
            if marker == 0xD9 {
                if i < bytes.len() {
                    out.extend_from_slice(&bytes[i..]);
                }
                return out;
            }
            continue;
        }

        // Length-prefixed segment.
        if header_end + 2 > bytes.len() {
            out.extend_from_slice(&bytes[i..]);
            return out;
        }
        let length =
            u16::from_be_bytes([bytes[header_end], bytes[header_end + 1]]) as usize;
        if length < 2 {
            // Malformed; copy the rest and bail.
            out.extend_from_slice(&bytes[i..]);
            return out;
        }
        let segment_end = header_end + length;
        if segment_end > bytes.len() {
            out.extend_from_slice(&bytes[i..]);
            return out;
        }

        let payload_start = header_end + 2;
        let is_app1_exif = marker == 0xE1
            && segment_end - payload_start >= 6
            && &bytes[payload_start..payload_start + 6] == b"Exif\0\0";
        // Common XMP marker: APP1 with "http://ns.adobe.com/xap/1.0/\0".
        let is_app1_xmp = marker == 0xE1
            && segment_end - payload_start >= 29
            && &bytes[payload_start..payload_start + 29]
                == b"http://ns.adobe.com/xap/1.0/\0";

        if !is_app1_exif && !is_app1_xmp {
            out.extend_from_slice(&bytes[i..segment_end]);
        }
        i = segment_end;

        // SOS marks the start of entropy-coded data — copy verbatim to EOI.
        if marker == 0xDA {
            if i < bytes.len() {
                out.extend_from_slice(&bytes[i..]);
            }
            return out;
        }
    }

    out
}

// ---------------------------------------------------------------------------
// TIFF: blank out the IFD0 ExifIFD (0x8769) and GPSInfo (0x8825) tag
// entries. The EXIF sub-IFD bytes themselves are left in place but are
// no longer reachable through standard parsers.
// ---------------------------------------------------------------------------

fn strip_tiff(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() < 8 {
        return bytes.to_vec();
    }
    let little = match &bytes[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return bytes.to_vec(),
    };
    let read_u16 = |b: &[u8]| -> u16 {
        if little {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        }
    };
    let read_u32 = |b: &[u8]| -> u32 {
        if little {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        }
    };
    let write_u16 = |v: u16| -> [u8; 2] {
        if little {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }
    };

    let magic = read_u16(&bytes[2..4]);
    if magic != 0x002A {
        return bytes.to_vec();
    }
    let ifd_off = read_u32(&bytes[4..8]) as usize;
    if ifd_off == 0 || ifd_off + 2 > bytes.len() {
        return bytes.to_vec();
    }

    let count = read_u16(&bytes[ifd_off..ifd_off + 2]) as usize;
    if ifd_off + 2 + count * 12 + 4 > bytes.len() {
        return bytes.to_vec();
    }

    let mut kept: Vec<[u8; 12]> = Vec::with_capacity(count);
    let mut removed = 0;
    for i in 0..count {
        let off = ifd_off + 2 + i * 12;
        let tag = read_u16(&bytes[off..off + 2]);
        if tag == 0x8769 || tag == 0x8825 {
            removed += 1;
            continue;
        }
        let mut entry = [0u8; 12];
        entry.copy_from_slice(&bytes[off..off + 12]);
        kept.push(entry);
    }
    if removed == 0 {
        return bytes.to_vec();
    }

    // Preserve the next-IFD pointer that originally followed the entries.
    let next_ifd_off = ifd_off + 2 + count * 12;
    let mut next_ifd_bytes = [0u8; 4];
    next_ifd_bytes.copy_from_slice(&bytes[next_ifd_off..next_ifd_off + 4]);

    let mut out = bytes.to_vec();

    // New entry count.
    let new_count_bytes = write_u16(kept.len() as u16);
    out[ifd_off..ifd_off + 2].copy_from_slice(&new_count_bytes);

    // Repacked entries.
    for (i, entry) in kept.iter().enumerate() {
        let dst = ifd_off + 2 + i * 12;
        out[dst..dst + 12].copy_from_slice(entry);
    }

    // Move the next-IFD pointer up to its new home.
    let new_next_off = ifd_off + 2 + kept.len() * 12;
    out[new_next_off..new_next_off + 4].copy_from_slice(&next_ifd_bytes);

    // Zero out the slack between the new pointer and the old position.
    let zero_start = new_next_off + 4;
    let zero_end = next_ifd_off + 4;
    for off in zero_start..zero_end {
        out[off] = 0;
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jpeg_with_exif() -> Vec<u8> {
        // SOI + APP1/Exif + APP0/JFIF + EOI.
        let mut buf = vec![0xFF, 0xD8];
        // APP1 EXIF: marker FFE1, length BE = 16 (2 length + 6 "Exif\0\0" + 8 payload).
        buf.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x10]);
        buf.extend_from_slice(b"Exif\0\0");
        buf.extend_from_slice(&[0x49, 0x49, 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00]);
        // APP0 JFIF: marker FFE0, length 16, "JFIF\0", version + density.
        buf.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        buf.extend_from_slice(b"JFIF\0");
        buf.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
        // EOI
        buf.extend_from_slice(&[0xFF, 0xD9]);
        buf
    }

    #[test]
    fn jpeg_app1_exif_segment_is_removed() {
        let original = jpeg_with_exif();
        let stripped = strip_exif("image/jpeg", &original);
        assert!(stripped.len() < original.len());
        // The marker bytes for APP1 Exif (0xFF 0xE1 followed by Exif\0\0) must be gone.
        let needle = b"Exif\0\0";
        assert!(original.windows(needle.len()).any(|w| w == needle));
        assert!(!stripped.windows(needle.len()).any(|w| w == needle));
        // APP0 JFIF must still be present.
        let jfif = b"JFIF\0";
        assert!(stripped.windows(jfif.len()).any(|w| w == jfif));
    }

    #[test]
    fn non_image_passes_through() {
        let bytes = b"plain data".to_vec();
        let out = strip_exif("application/octet-stream", &bytes);
        assert_eq!(out, bytes);
    }

    #[test]
    fn malformed_jpeg_passes_through() {
        let bytes = b"not actually a jpeg".to_vec();
        let out = strip_exif("image/jpeg", &bytes);
        assert_eq!(out, bytes);
    }

    #[test]
    fn tiff_without_exif_tags_unchanged() {
        // Minimal little-endian TIFF: header + 1 IFD entry (tag 0x0100 ImageWidth).
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(b"II");
        buf.extend_from_slice(&0x002Au16.to_le_bytes());
        buf.extend_from_slice(&8u32.to_le_bytes()); // first IFD offset
        // count = 1
        buf.extend_from_slice(&1u16.to_le_bytes());
        // entry: tag=0x0100, type=4 (LONG), count=1, value=320
        buf.extend_from_slice(&0x0100u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&320u32.to_le_bytes());
        // next IFD offset = 0
        buf.extend_from_slice(&0u32.to_le_bytes());

        let out = strip_exif("image/tiff", &buf);
        assert_eq!(out, buf);
    }

    #[test]
    fn jpeg_with_non_ff_after_soi_returns_remainder() {
        // SOI then garbage — exits via the "not a valid marker" branch.
        let bytes = vec![0xFF, 0xD8, 0x00, 0x01, 0x02];
        let out = strip_exif("image/jpeg", &bytes);
        assert_eq!(out, bytes);
    }

    #[test]
    fn jpeg_with_padding_ff_before_marker() {
        // SOI + extra 0xFF padding before APP0/JFIF + EOI.
        let mut buf = vec![0xFF, 0xD8];
        // Extra padding bytes (exercises the j+=1 loop).
        buf.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xE0, 0x00, 0x10]);
        buf.extend_from_slice(b"JFIF\0");
        buf.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
        buf.extend_from_slice(&[0xFF, 0xD9]);
        let out = strip_exif("image/jpeg", &buf);
        assert!(out.windows(5).any(|w| w == b"JFIF\0"));
    }

    #[test]
    fn jpeg_padding_runs_off_the_end() {
        // 0xFF padding that never terminates — exercises the j>=len bail.
        let buf = vec![0xFF, 0xD8, 0xFF, 0xFF, 0xFF];
        let out = strip_exif("image/jpeg", &buf);
        assert_eq!(out, buf);
    }

    #[test]
    fn jpeg_truncated_length_header() {
        // SOI + APP1 marker with only 1 byte of length (truncated).
        let buf = vec![0xFF, 0xD8, 0xFF, 0xE1, 0x00];
        let out = strip_exif("image/jpeg", &buf);
        // No panic; output preserves the truncated bytes from the marker on.
        assert!(out.len() >= 3);
    }

    #[test]
    fn jpeg_segment_length_too_small() {
        // SOI + APP0 marker with length=0 (malformed; must be >=2).
        let buf = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x01, 0xAA];
        let out = strip_exif("image/jpeg", &buf);
        assert!(!out.is_empty());
    }

    #[test]
    fn jpeg_segment_length_exceeds_buffer() {
        // SOI + APP0 marker declaring length 0xFFFF but no payload.
        let buf = vec![0xFF, 0xD8, 0xFF, 0xE0, 0xFF, 0xFF];
        let out = strip_exif("image/jpeg", &buf);
        assert!(!out.is_empty());
    }

    #[test]
    fn jpeg_xmp_segment_is_removed() {
        // SOI + APP1 XMP segment + EOI.
        let mut buf = vec![0xFF, 0xD8];
        let xmp_header = b"http://ns.adobe.com/xap/1.0/\0";
        // length = 2 (length itself) + 29 (header) = 31
        let length: u16 = 2 + xmp_header.len() as u16;
        buf.extend_from_slice(&[0xFF, 0xE1]);
        buf.extend_from_slice(&length.to_be_bytes());
        buf.extend_from_slice(xmp_header);
        buf.extend_from_slice(&[0xFF, 0xD9]);
        let out = strip_exif("image/jpeg", &buf);
        // XMP header should be gone.
        assert!(!out.windows(xmp_header.len()).any(|w| w == xmp_header));
    }

    #[test]
    fn jpeg_sos_segment_passes_through_to_eoi() {
        // SOI + APP0 JFIF + SOS + entropy data + EOI.
        let mut buf = vec![0xFF, 0xD8];
        buf.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        buf.extend_from_slice(b"JFIF\0");
        buf.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
        // SOS: marker FFDA, length 12 (2 length + 10 payload).
        buf.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x0C]);
        buf.extend_from_slice(&[0x03, 0x01, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3F, 0x00]);
        // Entropy-coded data.
        buf.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        // EOI.
        buf.extend_from_slice(&[0xFF, 0xD9]);
        let out = strip_exif("image/jpeg", &buf);
        // Output preserves the entropy data and EOI verbatim.
        assert!(out.windows(2).any(|w| w == [0xFF, 0xD9]));
    }

    #[test]
    fn jpeg_with_explicit_eoi_in_middle_returns_immediately() {
        // SOI + APP0 + early EOI marker.
        let mut buf = vec![0xFF, 0xD8];
        buf.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        buf.extend_from_slice(b"JFIF\0");
        buf.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
        // Premature EOI (standalone marker).
        buf.extend_from_slice(&[0xFF, 0xD9]);
        // Trailing data after EOI is appended (covers the post-EOI branch).
        buf.extend_from_slice(&[0xAA, 0xBB]);
        let out = strip_exif("image/jpeg", &buf);
        assert!(out.windows(2).any(|w| w == [0xFF, 0xD9]));
    }

    #[test]
    fn tiff_too_short_passes_through() {
        let bytes = vec![b'I', b'I', 0x2A, 0x00];
        let out = strip_exif("image/tiff", &bytes);
        assert_eq!(out, bytes);
    }

    #[test]
    fn tiff_with_bad_endian_marker_passes_through() {
        let bytes = vec![b'X', b'Y', 0, 0, 0, 0, 0, 0];
        let out = strip_exif("image/tiff", &bytes);
        assert_eq!(out, bytes);
    }

    #[test]
    fn tiff_big_endian_round_trip() {
        // BE TIFF with one ExifIFD tag — strips it.
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(b"MM");
        buf.extend_from_slice(&0x002Au16.to_be_bytes());
        buf.extend_from_slice(&8u32.to_be_bytes());
        buf.extend_from_slice(&2u16.to_be_bytes());
        // ImageWidth tag
        buf.extend_from_slice(&0x0100u16.to_be_bytes());
        buf.extend_from_slice(&4u16.to_be_bytes());
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(&320u32.to_be_bytes());
        // ExifIFD tag (0x8769) — stripped
        buf.extend_from_slice(&0x8769u16.to_be_bytes());
        buf.extend_from_slice(&4u16.to_be_bytes());
        buf.extend_from_slice(&1u32.to_be_bytes());
        buf.extend_from_slice(&64u32.to_be_bytes());
        // next IFD offset = 0
        buf.extend_from_slice(&0u32.to_be_bytes());
        let out = strip_exif("image/tiff", &buf);
        let new_count = u16::from_be_bytes([out[8], out[9]]);
        assert_eq!(new_count, 1);
    }

    #[test]
    fn tiff_wrong_magic_passes_through() {
        // II + wrong magic number.
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(b"II");
        buf.extend_from_slice(&0x1234u16.to_le_bytes());
        buf.extend_from_slice(&8u32.to_le_bytes());
        let out = strip_exif("image/tiff", &buf);
        assert_eq!(out, buf);
    }

    #[test]
    fn tiff_with_zero_ifd_offset_passes_through() {
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(b"II");
        buf.extend_from_slice(&0x002Au16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // zero offset
        let out = strip_exif("image/tiff", &buf);
        assert_eq!(out, buf);
    }

    #[test]
    fn tiff_with_truncated_ifd_passes_through() {
        // Valid TIFF header pointing to an IFD that the buffer is too
        // short to contain.
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(b"II");
        buf.extend_from_slice(&0x002Au16.to_le_bytes());
        buf.extend_from_slice(&8u32.to_le_bytes());
        // Declare count=5 but only supply enough bytes for 1 entry.
        buf.extend_from_slice(&5u16.to_le_bytes());
        buf.extend_from_slice(&[0u8; 12]);
        let out = strip_exif("image/tiff", &buf);
        assert_eq!(out, buf);
    }

    #[test]
    fn tiff_with_exif_tag_strips_it() {
        // LE TIFF with two entries: ImageWidth (0x0100) and ExifIFD (0x8769).
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(b"II");
        buf.extend_from_slice(&0x002Au16.to_le_bytes());
        buf.extend_from_slice(&8u32.to_le_bytes());
        buf.extend_from_slice(&2u16.to_le_bytes());
        // ImageWidth
        buf.extend_from_slice(&0x0100u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&320u32.to_le_bytes());
        // ExifIFD pointer
        buf.extend_from_slice(&0x8769u16.to_le_bytes());
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&64u32.to_le_bytes());
        // next IFD offset = 0
        buf.extend_from_slice(&0u32.to_le_bytes());

        let out = strip_exif("image/tiff", &buf);
        // Count must drop from 2 to 1, and the 0x8769 tag bytes must be absent
        // from the IFD entries area.
        let count = u16::from_le_bytes([out[8], out[9]]);
        assert_eq!(count, 1);
        // Entries area is bytes [10 .. 10 + 1*12]; the kept entry is ImageWidth.
        let kept_tag = u16::from_le_bytes([out[10], out[11]]);
        assert_eq!(kept_tag, 0x0100);
    }
}
