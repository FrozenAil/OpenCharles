use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use och_cert::CertificateAuthority;
use sha2::{Digest, Sha256};

/// Computes colon-separated uppercase SHA-256 fingerprint for a DER-encoded Root CA cert.
pub fn ca_sha256_fingerprint(ca: &CertificateAuthority) -> String {
    let digest = Sha256::digest(ca.ca_cert_der().as_ref());
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Builds an Apple `.mobileconfig` XML plist embedding the OpenCharles Root CA certificate.
pub fn build_ios_mobileconfig(ca: &CertificateAuthority) -> String {
    let cert_b64 = B64_STD.encode(ca.ca_cert_der().as_ref());
    let fingerprint = ca_sha256_fingerprint(ca).replace(':', "");
    let uuid_suffix = &fingerprint[..12.min(fingerprint.len())];
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>opencharles-root-ca.cer</string>
      <key>PayloadContent</key>
      <data>{cert_b64}</data>
      <key>PayloadDescription</key>
      <string>Adds the OpenCharles Root CA certificate for HTTPS inspection.</string>
      <key>PayloadDisplayName</key>
      <string>OpenCharles Root CA</string>
      <key>PayloadIdentifier</key>
      <string>dev.opencharles.ca.{uuid_suffix}</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>A1B2C3D4-E5F6-4789-8ABC-{uuid_suffix}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>OpenCharles Proxy Root CA</string>
  <key>PayloadIdentifier</key>
  <string>dev.opencharles.profile.{uuid_suffix}</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>F1E2D3C4-B5A6-4789-8DEF-{uuid_suffix}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#
    )
}

/// Builds a self-contained zero-external-asset responsive HTML onboarding page for `/pair`.
pub fn build_pairing_html(ca: &CertificateAuthority, user_agent: Option<&str>) -> String {
    let fingerprint = ca_sha256_fingerprint(ca);
    let ua_l = user_agent.unwrap_or("").to_ascii_lowercase();
    let is_ios = ua_l.contains("iphone") || ua_l.contains("ipad") || ua_l.contains("ipod");
    let is_android = ua_l.contains("android");
    let platform_label = if is_ios {
        "iOS Detected"
    } else if is_android {
        "Android Detected"
    } else {
        "Mobile Pairing"
    };
    let ios_open = if !is_android { " open" } else { "" };
    let android_open = if is_android { " open" } else { "" };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>OpenCharles Device Pairing</title>
<style>
  :root {{ color-scheme: dark light; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
  body {{ margin: 0; padding: 20px; background: #0f1115; color: #f2f4f8; line-height: 1.5; }}
  .card {{ max-width: 600px; margin: 0 auto; background: #181c24; border: 1px solid #2b3140; border-radius: 14px; padding: 20px; }}
  .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; background: #1d4ed8; color: #fff; font-size: 12px; font-weight: 600; }}
  h1 {{ margin: 10px 0 6px; font-size: 22px; }}
  .fp {{ background: #0b0d12; border: 1px solid #2b3140; border-radius: 8px; padding: 10px; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; word-break: break-all; }}
  .btns {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 16px 0; }}
  a.btn {{ display: inline-block; padding: 11px 16px; border-radius: 10px; text-decoration: none; font-weight: 600; font-size: 14px; }}
  a.primary {{ background: #2563eb; color: #fff; }}
  a.secondary {{ background: #2b3140; color: #f2f4f8; }}
  details {{ margin-top: 12px; border: 1px solid #2b3140; border-radius: 10px; padding: 10px 14px; background: #12151c; }}
  summary {{ cursor: pointer; font-weight: 600; }}
  pre {{ overflow-x: auto; background: #0b0d12; padding: 10px; border-radius: 8px; font-size: 12px; }}
</style>
</head>
<body>
  <main class="card">
    <span class="badge">{platform_label}</span>
    <h1>OpenCharles Root CA Pairing</h1>
    <p>Install the OpenCharles Root CA to inspect HTTPS, gRPC, and WebSocket traffic from this device. Verify the SHA-256 fingerprint matches your desktop window:</p>
    <div class="fp">{fingerprint}</div>
    <div class="btns">
      <a class="btn primary" href="/ios.mobileconfig">Download iOS Profile (.mobileconfig)</a>
      <a class="btn secondary" href="/ssl">Download PEM Certificate (.pem)</a>
    </div>
    <details{ios_open}>
      <summary>iOS / iPadOS Setup Checklist</summary>
      <ol>
        <li>Tap <strong>Download iOS Profile (.mobileconfig)</strong> and allow the download in Safari.</li>
        <li>Open <strong>Settings &rarr; Profile Downloaded</strong> and install <em>OpenCharles Proxy Root CA</em>.</li>
        <li>Open <strong>Settings &rarr; General &rarr; About &rarr; Certificate Trust Settings</strong> and enable full trust for <em>OpenCharles Root CA</em>.</li>
      </ol>
    </details>
    <details{android_open}>
      <summary>Android 7.0+ Setup &amp; network_security_config.xml</summary>
      <ol>
        <li>Tap <strong>Download PEM Certificate (.pem)</strong> and install via <strong>Settings &rarr; Security &rarr; Encryption &amp; credentials &rarr; Install a certificate &rarr; CA certificate</strong>.</li>
        <li>For debug builds targeting API 24+, add this snippet to <code>res/xml/network_security_config.xml</code>:</li>
      </ol>
      <pre>&lt;network-security-config&gt;
  &lt;debug-overrides&gt;
    &lt;trust-anchors&gt;
      &lt;certificates src="user" /&gt;
    &lt;/trust-anchors&gt;
  &lt;/debug-overrides&gt;
&lt;/network-security-config&gt;</pre>
    </details>
  </main>
</body>
</html>
"#
    )
}
