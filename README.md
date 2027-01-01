# pqc-tls-check

A small tool that checks how ready a public website or API endpoint is for post-quantum cryptography.

Give it a hostname and it reports:

- the negotiated TLS version and cipher
- the certificate's key type, size, signature algorithm and days to expiry
- which post-quantum hybrid key-exchange groups the server accepts: `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`
- a list of findings with a severity and a 0 to 100 score, mapped to CERT-In advisory CIAD-2026-0063 and RBI's Q-SAFE draft (Dec 2026)
- a CycloneDX 1.6 CBOM (cryptography bill of materials) for the endpoint, as JSON

## How the post-quantum probe works

Most Python installs ship an OpenSSL that can't speak ML-KEM yet, so the tool doesn't rely on it. For each hybrid group it sends a hand-built TLS 1.3 ClientHello that offers only that group, with an empty key share. A server that supports the group has to answer with a HelloRetryRequest naming it. A server that doesn't will pick nothing or send an alert. This works with any OpenSSL version and needs no extra libraries.

The normal handshake (protocol, cipher, certificate) uses Python's `ssl` module, and certificates are parsed with `cryptography`.

## Install

Python 3.9 or newer.

```
pip install -r requirements.txt
```

## Use

Command line:

```
python cli.py example.com cloudflare.com
python cli.py example.com --json
python cli.py example.com --cbom out      # writes out/example.com.cbom.json
```

Web page:

```
uvicorn app:app --reload
```

Then open http://127.0.0.1:8000, enter a hostname, and download the CBOM from the results page.

## Limits

- It checks one public TLS endpoint at a time. It does not look at source code, internal services, keystores or libraries.
- `?` or "unknown" means the probe got no clear answer, for example from a firewall or a TLS 1.2-only server. Treat that as not quantum-safe until confirmed.
- Run it from a normal connection. A corporate proxy or antivirus that inspects HTTPS will show its own certificate and settings instead of the site's.
- Only scan sites you own or ordinary public websites, and don't run it in bulk against third parties.

## License

MIT
