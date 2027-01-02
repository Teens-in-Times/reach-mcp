//! Synthetic TLS 1.3 record & large post-quantum hybrid `ClientHello` wire builders.

pub fn wrap_tls_record(content_type: u8, minor_ver: u8, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= 16_384);
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.push(content_type);
    rec.push(0x03);
    rec.push(minor_ver);
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    rec
}

/// Build a valid TLS 1.3 `ClientHello` handshake message (`0x01 || uint24_len || body`)
/// with a large synthetic PQ hybrid `key_share` extension before `server_name` (`0x0000`)
/// so the `server_name` extension crosses into the second TLS record (> 16,384 B).
pub fn build_large_pq_client_hello(sni: &str, key_share_len: usize) -> Vec<u8> {
    let mut exts = Vec::with_capacity(key_share_len + 128);
    exts.extend_from_slice(&0x1a1au16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&(key_share_len as u16).to_be_bytes());
    for i in 0..key_share_len {
        exts.push((i % 251) as u8);
    }

    let host_bytes = sni.as_bytes();
    let list_len = 1 + 2 + host_bytes.len();
    let sni_ext_len = 2 + list_len;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&(list_len as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(host_bytes);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x55u8; 32]);
    body.push(32);
    body.extend_from_slice(&[0xAAu8; 32]);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0x00);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let body_len = body.len();
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x01);
    hs.push(((body_len >> 16) & 0xff) as u8);
    hs.push(((body_len >> 8) & 0xff) as u8);
    hs.push((body_len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}
