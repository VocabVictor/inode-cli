use inode_cli::{captcha_image, platform, protocol::*};
use std::{io::Cursor, time::Duration};

#[test]
fn rejects_non_https_and_nested_blob_endpoints() {
    let base = gateway("https://vpn.example").unwrap();
    assert!(endpoint(&base, "blob:https://vpn.example/id").is_err());
    assert!(
        endpoint(
            &base,
            &format!("{}https://vpn.example/id", "blob:".repeat(2000))
        )
        .is_err()
    );
    assert!(endpoint(&base, "https://vpn.example/allowed").is_ok());
}

#[test]
fn route_and_address_boundaries() {
    for route in ["0.0.0.0/1", "127.0.0.0/8", "169.254.1.1/32", "224.0.0.0/4"] {
        assert!(platform::validate_routes(&[route.parse().unwrap()], &[]).is_err());
    }
    for route in ["8.8.8.8/32", "192.0.0.0/8", "0.0.0.0/0"] {
        assert!(platform::validate_advertised_route(route.parse().unwrap()).is_err());
    }
    assert!(platform::validate_advertised_route("10.18.30.0/24".parse().unwrap()).is_ok());
    assert!(
        platform::validate_routes(
            &["10.18.30.0/24".parse().unwrap()],
            &["10.18.30.1".parse().unwrap()]
        )
        .is_err()
    );
    for address in [
        "0.0.0.0",
        "127.0.0.1",
        "169.254.2.3",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        assert!(platform::validate_assigned_address(address.parse().unwrap()).is_err());
    }
}

#[tokio::test]
async fn proxy_only_accepts_supported_http_configuration() {
    let base = gateway("https://127.0.0.1").unwrap();
    for proxy in [
        "https://127.0.0.1:8080",
        "socks5://127.0.0.1",
        "http://u:p@127.0.0.1",
        "http://127.0.0.1/path",
    ] {
        let session = Session::new(base.clone(), None, None, Duration::from_secs(1)).unwrap();
        assert!(session.with_proxy(Some(proxy.parse().unwrap())).is_err());
    }
    let session = Session::new(base, None, None, Duration::from_secs(1))
        .unwrap()
        .with_proxy(Some("http://127.0.0.2:8080".parse().unwrap()))
        .unwrap();
    let addresses = session.protected_addresses().await.unwrap();
    assert!(addresses.contains(&"127.0.0.1".parse().unwrap()));
    assert!(addresses.contains(&"127.0.0.2".parse().unwrap()));
    let session = Session::new(
        gateway("https://127.0.0.1").unwrap(),
        None,
        None,
        Duration::from_secs(1),
    )
    .unwrap()
    .with_proxy(Some("http://192.0.2.2:8080".parse().unwrap()))
    .unwrap();
    let error = match session
        .open_tunnel_with_routes(&["192.0.2.2/32".parse().unwrap()])
        .await
    {
        Ok(_) => panic!("Proxy-capturing VPN route was accepted"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("capture"));
}

#[tokio::test]
async fn handshake_rejects_route_flood_and_invalid_headers() {
    let routes = "10.0.0.0/8;".repeat(platform::MAX_ROUTES + 1);
    for input in [
        format!("HTTP/1.1 200 OK\r\nIPADDRESS: 10.1.2.3\r\nROUTES: {routes}\r\n\r\n"),
        "HTTP/1.1 200 OK\r\nIPADDRESS: 127.0.0.1\r\n\r\n".into(),
        "HTTP/1.1 200 OK\r\nIPADDRESS: 10.1.2.3\r\nROUTES: \x1b[2J\r\n\r\n".into(),
    ] {
        assert!(read_handshake(&mut input.as_bytes()).await.is_err());
    }
}

#[test]
fn oversized_captcha_is_rejected_before_processing() {
    let mut png = Cursor::new(Vec::new());
    image::RgbImage::new(2049, 1)
        .write_to(&mut png, image::ImageFormat::Png)
        .unwrap();
    assert!(captcha_image::decode(png.get_ref()).is_err());
    assert!(captcha_image::decode(&vec![0; captcha_image::MAX_CAPTCHA_BYTES + 1]).is_err());
}

#[tokio::test]
async fn deterministic_protocol_mutation_fuzz_smoke() {
    let gateway_url = gateway("https://vpn.example").unwrap();
    let mut seed = 0x5ac3_91d7u32;
    let templates: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nIPADDRESS: 10.1.2.3\r\nROUTES: 10.20.0.0/16\r\n\r\n",
        b"<data><gatewayinfo><url><login>/login</login></url></gatewayinfo></data>",
        b"\x01\x00\x00\x14\x45\x00\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    ];
    for iteration in 0..4096 {
        let mut bytes = templates[iteration % templates.len()].to_vec();
        for _ in 0..iteration % 8 + 1 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let offset = seed as usize % bytes.len();
            bytes[offset] ^= (seed >> 16) as u8;
        }
        let _ = read_handshake(&mut bytes.as_slice()).await;
        let mut frames = Frames::default();
        for chunk in bytes.chunks(7) {
            if frames.feed(chunk).is_err() {
                break;
            }
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            let _ = gateway_info(&gateway_url, text);
            let _ = endpoint(&gateway_url, text);
            let _ = login_succeeded(text);
        }
    }
}
