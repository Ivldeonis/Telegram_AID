# Security: how it works and what it protects against

**English** | [Українська](SECURITY-uk.md)

This text is for the project page on GitHub. It honestly describes the
threat model: what the app protects and what it does not. No marketing
promises.

## What this is

An unofficial text-only Telegram client disguised as a working
calculator. Private chats only, text only: no groups, channels, calls or
media. Its own end-to-end encryption runs on top of Telegram, so neither
the Telegram server nor your provider can read message contents.

## Calculator codes

- The app opens as an ordinary calculator that honestly calculates.
- Entry code + "=" opens the hidden section. Wipe code + "=" silently
  erases all local data: the database, keys and the session on this phone.
- Codes are never stored in the clear: only hashes, and the database and
  secret keys are encrypted with a key derived from the entry code.
- Minimising locks the app immediately and brings back the calculator.
  Screenshots in the hidden section are blocked, there are no notifications.
- Wiping is local: ciphertexts on the Telegram server and the session in
  the account's device list remain until deleted separately.

The disguise protects against a casual glance, not against forensics:
the app is visible in Android settings, its size and internet permission
are unusual for a calculator, and traffic goes to Telegram servers.

## Encryption

- Every device has its own key pair. The secret key never leaves the
  phone and is stored encrypted. The public key is the "code" peers
  exchange; it is not secret.
- The identity code only establishes a chat session and authenticates
  the peer. Messages are encrypted with ratcheting session keys (a
  ratchet, like Signal): every message with its own one-time key, used
  keys are deleted. That is forward secrecy: compromising the phone now
  does not open earlier messages — their keys no longer exist.
- The message algorithm is ChaCha20-Poly1305 (older app versions used
  AES-256-GCM; their messages are still readable).
- Tampering in transit is detected: decryption honestly fails instead of
  showing altered text.
- Chat code expiry: if a chat has been silent longer than the chosen
  period, the code is reset and the encrypted messages are deleted. The
  end-conversation button does the same manually. Expiry is checked on
  unlock or when the chat is opened; the app does nothing in the
  background.

The limit of forward secrecy: if the phone is stolen unlocked right now,
future messages of the current session are at risk until the peer replies
and the ratchet takes a step. The past stays protected.

## Exchanging codes: how safe is it right inside Telegram

Sending the code itself is safe: it is a public key, nothing can be
decrypted with it. Substitution is the danger: Telegram messages have no
end-to-end encryption, so the server, or whoever hijacked an account
session, could in theory replace the code with their own. The peer would
then encrypt to the middleman, who re-encrypts onwards — invisibly to both.

Fingerprint verification protects against substitution: the app shows
digits computed from both keys. Substitute a key and the digits will not
match. Until the key is verified, sending messages is blocked.

Ranked by reliability, best first:

1. **QR code in person** — substitution is impossible, nothing is left
   in Telegram.
2. **Code via another channel** (voice, another messenger) plus
   fingerprint verification. The code can be copied and entered manually;
   the app clears the clipboard itself after a minute.
3. **Code right in Telegram, fingerprint verified via another channel** —
   safe, substitution shows up at verification. Only a trace remains: the
   service message with the code is visible in the chat and shows that
   both sides use the app.
4. **Code in Telegram without verification** — contents are protected
   from passive reading by the server, but not from active substitution.

The main rule: **the fingerprint must never be compared in the same chat
where the code was exchanged** — a middleman would forge the digits too.
Verification has to go through a channel you trust separately.

## What Telegram still sees

- Who you are: phone number, account, device session, IP address,
  connection times. The session is visible in the device list in the
  official Telegram.
- Metadata: who wrote to whom and when, approximate message sizes, read
  receipts, edits and deletions.
- The ciphertexts themselves: messages are stored on the server as
  unreadable blocks.
- All chats and groups of the account: the app not showing groups hides
  them only on this phone.
- Unencrypted messages: if the peer writes plaintext from the regular
  Telegram, the server reads it, and the app marks such a message
  "not encrypted".

Telegram does not see: the contents of encrypted messages, secret keys,
entry and wipe codes, calculator computations, or fingerprint
verification done outside Telegram. Your provider sees the connection to
Telegram servers, its timing and volume, but not the contents.

## Planned next

- Proxy in settings (MTProto/SOCKS5/HTTP), and through it Tor (Orbot) or
  your own VPN as a separate app.
- Every user entering their own api_id/api_hash, so there is no tie to
  the app's author.
- Interface language support.

## Disclaimer

This is an unofficial client, not affiliated with Telegram. No app
protects you from a peer taking screenshots, an unlocked phone in
someone else's hands, or being forced to reveal the entry code. Judge
the risks honestly and do not rely on the disguise as your only defence.

About proxy and Tor: if the connection goes through a proxy server, its
operator sees your IP address and the fact of connecting to Telegram, but
not message contents — the MTProto transport and our encryption on top of
it stay closed. Tor works through the separate Orbot app (SOCKS5 on
127.0.0.1:9050), your own VPN through a separate WireGuard app: the
calculator never asks for VPN permission. Signing in to Telegram via Tor
or a foreign IP address may trigger additional account checks.
