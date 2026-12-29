# Calculator · Telegram AID

**English** | [Українська](README-uk.md)

![Android 9+](https://img.shields.io/badge/Android-9%2B-3ddc84)
![arm64](https://img.shields.io/badge/arch-arm64-blue)
![Version 0.4](https://img.shields.io/badge/version-0.4-teal)
![License MIT](https://img.shields.io/badge/license-MIT-green)

A working calculator with a hidden text-only Telegram client for private
chats inside, protected by its own end-to-end encryption on top of
Telegram. An unofficial client, not affiliated with Telegram.

No groups, channels, calls, media, stickers or voice messages at all —
text only. Android 9+ (minSdk 28), arm64, the only permission is
INTERNET. Interface in English, Ukrainian, Russian and Polish.

<p align="center">
  <img src="docs/screenshots/calculator.svg" width="19%" alt="Calculator">
  <img src="docs/screenshots/private-chats.svg" width="19%" alt="Private chats">
  <img src="docs/screenshots/encrypted-chat.svg" width="19%" alt="Encrypted chat">
  <img src="docs/screenshots/key-verification.svg" width="19%" alt="Key verification">
  <img src="docs/screenshots/security-proxy.svg" width="19%" alt="Security and proxy">
</p>

*Illustrative renders of the actual screens, not photos from a device.
Screenshots inside the hidden section are blocked by design.*

**Documentation:**
- [docs/SECURITY.md](docs/SECURITY.md) — threat model: what is protected,
  what Telegram still sees, how to exchange key codes safely and why the
  fingerprint must never be compared in the same chat.
- [docs/PROTOCOL.md](docs/PROTOCOL.md) — the encryption laid out on
  shelves: five layers, chat states, deadlock-free session rules,
  message formats.
- [ROADMAP-uk.md](ROADMAP-uk.md) — roadmap and decision history
  (Ukrainian).

## Features

- A real, working calculator as the front door
- Entry code opens the hidden section, a separate wipe code silently
  erases all local data
- Private chats only, text only — groups are not even shown
- Own end-to-end encryption: ChaCha20-Poly1305 with a Double Ratchet
  (forward secrecy, like Signal)
- Key exchange by QR in person, manually via another channel, or by a
  service message in chat; sending stays blocked until the fingerprint
  is verified out of band
- Long texts up to 50,000 characters, compressed and split automatically
- Chat code expiry and a "delete messages and code" button
- SOCKS5 / MTProto / HTTP proxy, one-tap Tor preset via Orbot
- Your own api_id/api_hash — no built-in credentials, no tie to the author
- Auto-lock on minimise, screenshots blocked, no notifications

## How it works

1. The app opens as an ordinary calculator that honestly calculates.
2. First run: `0000=` opens setup — entry code, wipe code and your own
   api_id/api_hash (see below).
3. Entry code + `=` opens the hidden section. Wipe code + `=` silently
   erases all local data and returns a fresh calculator. A wrong code
   just shows the calculation result.
4. Minimising locks the app immediately. Screenshots in the hidden
   section are blocked, there are no notifications.

## Encryption

- Every device has its own key pair (ECDH P-256). The secret key never
  leaves the phone and is stored encrypted with a key derived from the
  entry code.
- The identity code only establishes a chat session and authenticates
  the peer. Messages are encrypted with ratcheting session keys (Double
  Ratchet, like Signal): every message with its own one-time
  ChaCha20-Poly1305 key, used keys are deleted. That is forward
  secrecy — compromising the phone now does not open earlier messages.
- Key exchange: QR in person, manually via another channel, or a service
  message in chat. Until the fingerprint is verified out of band,
  sending is blocked. The app never sends plaintext.
- Long texts up to 50,000 characters are compressed and split into parts.
- Chat code expiry or the end-conversation button deletes the encrypted
  messages and resets the code and session.
- SOCKS5 / MTProto / HTTP proxy in settings, Tor preset via Orbot; your
  own VPN (WireGuard) runs as a separate app — the calculator never
  asks for VPN permission.

What Telegram still sees — metadata, ciphertexts, the device session —
is honestly described in [docs/SECURITY.md](docs/SECURITY.md). The
disguise protects against a casual glance, not against forensics.

## Your own api_id / api_hash

There are no built-in api credentials in the code and no tie to the
author. Every user enters their own at first setup:

1. Go to https://my.telegram.org and sign in with your phone number.
2. Open **API development tools** and create an app.
3. Enter the api_id and api_hash you get into the app.

They are stored only on the phone, encrypted. Never send them to anyone
or commit them to a repository.

## Build

No Gradle: Kotlin plus a manual build via `build.sh`. You need a JDK,
the Android SDK (build-tools 34, platform android-34), kotlinc, python3
with Pillow, zip/unzip.

TDLib binaries are not in the repository (the generated `TdApi.java`
is). Put the arm64 `.so` files (`libtdjni.so`, `libcryptox.so`,
`libsslx.so`) into `app/src/main/jniLibs/arm64-v8a/`. The author's build
uses binaries from [EasyTDlib](https://github.com/kcvabeysinghe/EasyTDlib),
stated to be built from the Telegram X tree (TDLib 1.8.63); the exact
commit has not been independently verified, so for serious use build
TDLib from the official source at https://github.com/tdlib/td.

```bash
./build.sh basic   # "Calculator",  app.calculator.basic
./build.sh plus    # "Calculator+", app.calculator.plus — a second copy
                   # for a second account on the same phone
```

The signing key is created locally on the first build
(`KEYSTORE_PASSWORD` sets the password) and never enters the repository.
Icons are generated by `tools/make_icons.py` when missing.

Crypto tests: `tests/RatchetTest.kt` (JVM) — ChaCha, legacy AES formats,
two-party ratchet simulation, forward secrecy, long texts in parts,
session-establishment deadlock scenarios.

## Status

Version 0.4: interface languages, proxy/Tor, own api credentials.
Session establishment and encrypted messaging between two accounts are
confirmed on a real phone. Next steps are in the roadmap.

## Disclaimer

This is an unofficial client. No app protects you from a peer taking
screenshots, an unlocked phone in someone else's hands, or being forced
to reveal the entry code. Judge the risks honestly.

## License

MIT, see [LICENSE](LICENSE). TDLib and its Java bindings are distributed
under their own authors' licenses.
