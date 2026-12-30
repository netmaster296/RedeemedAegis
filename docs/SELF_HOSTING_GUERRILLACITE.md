# Self-Hosting `guerrillacite.com` (and Multi-Domain Fleets) on RedeemedAegis

This step-by-step guide walks through replacing Cloudflare completely for a real multi-domain production fleet — such as **`guerrillacite.com`**, **`billing.guerrillacite.com`**, **`downloads.guerrillacite.com`**, **`guerillacite.com`**, **`guerrillalawfare.legal`**, and **`guerillalawfare.legal`** — using **RedeemedAegis v0.3**:
- **Native TLS 1.3 (`rustls`) + Multi-Domain SNI** with 60-second zero-downtime Let's Encrypt certificate hot-reloading (`[tls.sni]`)
- **Per-Host Virtual Routing (`[vhost.<host>]`)**: hidden `newnet` origins, permanent `301` redirects, and **direct zero-RAM large-file streaming (`Range`/`206` Partial Content)** for gigabyte-scale installers (`1.42 GB` `.exe`)
- **Cloudflare Pages-compatible `_headers`** security headers + strict unknown-`Host` (`421`) rejection
- **Outbound-only multi-vhost `aegis-origin`** with `PT_NACK` WAN fragment recovery, concurrent bounded worker threads, and `PT_PING`/`PT_PONG` auto-healing
- **AVX2 WAF**, hierarchical DDoS shield, Singleflight edge caching, and optional Ed25519 DNSSEC

---

## Architecture for a Real Public Site

```text
  Browsers / APIs (HTTPS :443, HTTP :80 ACME/Redirect, DNS/DoH)
                              │
                              ▼
    ┌───────────────────────────────────────────────────┐
    │  Edge VPS PoP (`aegis-pop`) — Public Static IP    │
    │  Oracle Always Free ($0) or $4-6/mo VPS           │
    │  • Native TLS 1.3 (rustls + Let's Encrypt reload) │
    │  • AVX2 WAF + DDoS Shield + Edge Cache + DNSSEC   │
    │  • UDP :7443 Zero-Trust Tunnel Listener           │
    └─────────────────────────▲─────────────────────────┘
                              │ Outbound-only UDP (`Noise_IK` + Forward PQ-PSK)
                              │ Origin NEVER opens any public port!
    ┌─────────────────────────┴─────────────────────────┐
    │  Hidden Origin (`aegis-origin`)                   │
    │  • Proxies to http://127.0.0.1:3000 (your app)    │
    │    OR serves --static-dir /var/www/guerrillacite  │
    └───────────────────────────────────────────────────┘
```

---

## Step 1 — Generate Your Cryptographically Paired Site Bundle

Run `aegis-ctl init-site` once to generate persistent **`newnet`** Ed25519/X25519 identity keys (`pop.key`, `origin.key`), a shared 256-bit `pq_psk`, `aegis-pop.toml`, `aegis-origin.toml`, and dev TLS certs:

```bash
cargo build --release --bins

./target/release/aegis-ctl init-site \
  guerrillacite.com \
  <YOUR_EDGE_VPS_PUBLIC_IP> \
  http://127.0.0.1:3000 \
  ./guerrillacite-bundle
```

*(If `guerrillacite.com` is a static site rather than a dynamic web server, edit `guerrillacite-bundle/aegis-origin.toml` and replace `upstream_http = "..."` with `static_dir = "/var/www/guerrillacite"`.)*

---

## Step 2 — Deploy `aegis-pop` on Your Public Edge VPS

1. Copy `target/release/aegis-pop` to `/usr/local/bin/aegis-pop` and copy `aegis-pop.toml`, `pop.key`, `fullchain.pem`, and `privkey.pem` into `/etc/redeemedaegis/` (chmod `600` on `pop.key` and `privkey.pem`!).
2. Open firewall ports on the Edge VPS:
   - `80/tcp` (ACME HTTP-01 + automatic `301` HTTPS redirect)
   - `443/tcp` (TLS 1.3 HTTPS + DoH `/dns-query`)
   - `7443/udp` (outbound-only `aegis-origin` encrypted tunnel)
   - `53/udp` + `53/tcp` (optional, if running RedeemedAegis as authoritative DNSSEC nameserver)
3. Start `aegis-pop` via systemd ([`deploy/systemd/aegis-pop.service`](../deploy/systemd/aegis-pop.service)) or Docker ([`deploy/Dockerfile`](../deploy/Dockerfile)):
   ```bash
   sudo mkdir -p /var/www/aegis-acme
   sudo systemctl enable --now aegis-pop
   ```

---

## Step 3 — Safe Staged Cutover + Free Automatic Let's Encrypt TLS 1.3

**Pro tip:** Test on a staging subdomain (`edge.guerrillacite.com`) BEFORE changing apex `guerrillacite.com` DNS!

1. Point an `A` record for `guerrillacite.com` (and `www.guerrillacite.com`, or first `edge.guerrillacite.com`) to `<YOUR_EDGE_VPS_PUBLIC_IP>`.
2. Obtain a free Let's Encrypt certificate directly through RedeemedAegis's built-in `:80` ACME HTTP-01 responder:
   ```bash
   sudo certbot certonly --webroot \
     -w /var/www/aegis-acme \
     -d guerrillacite.com -d www.guerrillacite.com
   ```
3. Update `[tls]` in `/etc/redeemedaegis/aegis-pop.toml` to point to:
   ```toml
   cert_pem = "/etc/letsencrypt/live/guerrillacite.com/fullchain.pem"
   key_pem  = "/etc/letsencrypt/live/guerrillacite.com/privkey.pem"
   ```
4. Restart `aegis-pop` once. From then on, `aegis-pop` watches `fullchain.pem` every 60 seconds and **hot-reloads renewed Let's Encrypt certs automatically with zero downtime!**

---

## Step 4 — Connect Your Hidden Origin (`aegis-origin`)

On the private server (or home machine behind NAT!) hosting the real `guerrillacite.com` application or static folder:
1. Copy `target/release/aegis-origin`, `aegis-origin.toml`, and `origin.key` (NEVER copy `pop.key` to the origin!).
2. Keep ALL inbound firewall ports closed on the origin server!
3. Start `aegis-origin`:
   ```bash
   ./aegis-origin --config ./aegis-origin.toml
   ```
4. Verify in your browser: `https://guerrillacite.com` now serves with **TLS 1.3 + HSTS**, `X-Aegis-NodeId: nn1-...`, `X-Aegis-Cache: MISS -> HIT`, and AVX2 WAF protection!

---

## Honest Operational Limits to Keep in Mind

- **Volumetric L3/L4 DDoS:** A 1–2 VPS cluster stops L7 app attacks, scrapers, SQLi/XSS/smuggling, and cache stampedes effortlessly, and completely hides your origin IP — but cannot absorb a 100+ Gbps volumetric botnet flood saturating a single VPS NIC. For multi-PoP resilience, deploy 2–3 edge VPSes in different regions and list all `edge_tunnel_addr` endpoints in `aegis-origin.toml`.
- **Audit Status:** RedeemedAegis is self-audited (`docs/SECURITY_AUDIT.md`) and not yet third-party audited; review your risk profile before storing regulated PII or payment credentials.
