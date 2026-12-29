# Encryption on shelves: rules and states

**English** | [Українська](PROTOCOL-uk.md)

This document is the single source of truth for how the encryption is
built and how exactly every step must happen. The code, the README and
the GitHub page must match this document, not the other way round.

## Five layers

### Layer 1. Calculator and local codes
- The app opens as a calculator. Entry code + "=" opens the hidden
  section, wipe code + "=" erases all local data.
- Codes are stored only as hashes. The Telegram database, secret keys
  and session state are encrypted with a master key unlocked by the
  entry code.
- Minimising means locking immediately. Screenshots in the hidden
  section are blocked, there are no notifications.
- This layer protects data on the phone. It has nothing to do with
  messages.

### Layer 2. Identity code (device key pair)
- Every installation has its own pair: a secret key (never leaves the
  phone) and a public key — the "code" peers exchange.
- The identity code does NOT decrypt messages. Its job is to confirm the
  peer is genuine and to establish a chat session.
- Rotation ("Create a new key code") means a new pair; all sessions and
  verifications are reset and the exchange is done again.

### Layer 3. Code exchange and verification
- The code can be handed over by QR in person, manually via another
  channel (copy/paste), or by a service message in the Telegram chat.
- The code itself is not secret. Only substitution by a middleman is
  dangerous.
- The digit fingerprint is computed from both public keys. Fingerprint
  verification goes only through a channel outside the chat where the
  code was exchanged.
- Until the key is verified, sending is blocked. The app never sends
  plaintext.

### Layer 4. Chat session (forward secrecy)
- After verification the sides exchange ephemeral session keys (the
  CALC2:INIT service message). The session root key is derived from both
  pairs: identity↔identity and ephemeral↔ephemeral.
- Then the ratchet runs (Double Ratchet): every message is encrypted
  with its own one-time ChaCha20-Poly1305 key, used keys are deleted,
  and when the conversation changes direction the keys are re-mixed
  through a fresh ephemeral pair.
- Consequence: compromising the phone now does not open earlier
  messages. Their keys no longer exist.
- Session state is stored only encrypted with the layer 1 master key.

### Layer 5. Ending: expiry and deletion
- Chat code expiry (never / 1 / 7 / 30 days of silence) or the "Delete
  messages and code" button manually: the chat's encrypted messages are
  deleted from Telegram, and the peer key, verification and session
  state are reset. After that only a fresh exchange from layer 3.
- Expiry is checked on unlock and when the chat is opened. In the
  background the app does nothing and deletes nothing on its own.
- Deletion does not touch ordinary plaintext messages and does not
  guarantee erasing copies the peer already made.

## Chat states and transitions

Every chat is always in one state. The banner in the chat must name the
state in human words and the next action, not "something has to happen".

| State | What the user sees | What they can do |
|---|---|---|
| NO_KEY | "No peer key" + exchange buttons | Exchange the code (QR / manually / in chat) |
| KEY_UNVERIFIED | "Compare the fingerprint digits" + digits | Verify out of band, confirm |
| VERIFIED_NO_SESSION | "Establish a secure session" + button | Press the button or just write a message — the session establishes itself |
| WAITING_REPLY | "Request sent. Open this chat in the peer's app" + "Send request again" button | Wait or send again |
| SESSION_READY | No banner, a lock in the chat list | Write messages |
| ENDED | "Conversation ended / code expired" + exchange buttons | Start again from layer 3 |

Transitions:
- NO_KEY → KEY_UNVERIFIED: the peer's code received by any means. Manual
  code entry via another channel gives a verified key right away.
- KEY_UNVERIFIED → VERIFIED_NO_SESSION: the user confirmed the fingerprint.
- VERIFIED_NO_SESSION → WAITING_REPLY: CALC2:INIT sent.
- WAITING_REPLY → SESSION_READY: the peer's CALC2:INIT received.
- Any state → ENDED: expiry, delete button, identity code rotation, a new
  identity code from the peer.
- ENDED → NO_KEY: a fresh code exchange.

## Session establishment rules (anti-deadlock)

1. Either side may initiate a session. Both initiating at once is normal;
   one session is built and roles are decided deterministically.
2. On an incoming CALC2:INIT the app replies with its own INIT
   automatically, with no user action, even if its session is already
   established and it already sent its INIT. Otherwise the side that
   reset its state would wait forever.
3. INIT replies must not form an endless ping-pong: reply only to an INIT
   with a new ephemeral key, or no more often than once every few seconds
   per chat.
4. An INIT missed in the background is picked up from history on unlock
   and when the chat is opened — not only the last message and not only
   for chats without a key.
5. A manual repeat request is always available in the WAITING_REPLY state.
6. A message written before the session is established is queued and sent
   by itself as soon as the session is ready. The user is honestly told
   what exactly we are waiting for: a reply from the peer's app.
7. An old INIT from history does not break a working session. An INIT
   with a new ephemeral key after ending/rotation honestly restarts the
   session for both sides.
8. If the peer is on an old version without sessions, the banner says so
   plainly: "the peer needs version 0.3 or newer".

## Message formats in Telegram

- `CALC1:KEY:` — identity code exchange in chat (fallback method).
- `CALC2:INIT:` — ephemeral session establishment key.
- `CALC2:MSG:` / `CALC2:PART:` — ChaCha20 encrypted message, long ones
  in parts, reassembled automatically.
- `CALC1:MSG/MSG2/PART:` — old AES formats, read-only.
- Service messages are not shown as ordinary text, but in the official
  Telegram they are visible as blocks — that is a trace of using the app,
  honestly stated in the security section.

## What Telegram sees

Metadata (who, to whom, when, size), ciphertexts, the device session, all
chats and groups of the account. It does not see: encrypted message
contents, secret keys, calculator codes, or fingerprint verification
outside Telegram.
