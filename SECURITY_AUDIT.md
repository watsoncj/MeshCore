# MeshCore Firmware Security Audit

**Subject:** `meshcore-dev/MeshCore` (synced from upstream `main` at commit `c940ea5`)
**Scope:** Core library (`src/`), examples (`examples/companion_radio`, `simple_repeater`, `simple_room_server`, `simple_secure_chat`, `kiss_modem`, `simple_sensor`), helpers, board variants, bridges.
**Methodology:** Source review of crypto primitives, packet parsers, application-layer command handlers, ACL/auth flows, transport interfaces (BLE/Wi-Fi/UART), bridges, OTA flow, RNG sources, key storage, and replay protection. Findings cite `file:line` against the source tree at the time of this audit.

---

## TL;DR

MeshCore's wire crypto, RNG, replay defences, ACL/auth model, and OTA flow all have significant weaknesses. The most urgent items:

| # | What | Why it matters |
|---|---|---|
| **CRIT-A** | Unauthenticated stack/object overflow in `simple_repeater` ANON-REQ handlers (`reply_path[64]` filled with up to 252 attacker bytes). | One LoRa packet, no auth, smashes adjacent class fields & potentially return address. Affects every device flashed as a repeater. |
| **CRIT-B** | Default admin password is the literal string `"password"`. | Anyone within RF range with the public key (which is advertised) gets `PERM_ACL_ADMIN` and can `reboot`, `set prv.key`, `erase`, `start ota`, etc. |
| **CRIT-C** | AES-128 used in **ECB mode** with zero-padding, authenticated by only a **16-bit HMAC tag**. | Plaintext patterns leak; per-attempt forgery odds 1-in-65 536 with no rate limiting; group/PSK messages distinguishable across senders. |
| **CRIT-D** | OTA opens a **passwordless `MeshCore-OTA` Wi-Fi AP** and serves **unsigned** firmware uploads via ElegantOTA. | Once `start ota` is issued (which any admin — incl. default-password attacker — can do remotely), anyone in Wi-Fi range can install arbitrary firmware. |
| **CRIT-E** | Out-of-bounds indexing in `Mesh::onRecvPacket` PAYLOAD_TYPE_PATH handler — decrypted `path_len` byte is unchecked. | Authenticated peer can drive `k` to 254 against a 184-byte stack buffer; downstream `extra_len` underflows. |
| **CRIT-F** | `StdRNG` is Arduino's LCG (`random()`), seeded once from a **31-bit** `radio.random()` value (some variants seed from `millis()`). Used for ACK CRC blobs, retry delays, group-channel padding, the BLE PIN randomiser, and in `simple_secure_chat` for identity-key generation. | After observing a handful of outputs the stream is predictable; in `simple_secure_chat` users' Ed25519 keys are brute-forceable in ~10⁵ tries. |
| **CRIT-G** | ESP-NOW bridge uses repeating-key XOR (`bridge_secret[i % keyLen]`) and crashes (`%0` / div-by-zero) if `bridge_secret` is empty. | "Encryption" is broken with one known-plaintext byte; empty-secret typo bricks the bridge against a single received frame. |
| **CRIT-H** | `ENABLE_PRIVATE_KEY_IMPORT=1` and `ENABLE_PRIVATE_KEY_EXPORT=1` are set by default in the root `platformio.ini`. | Anyone who can pair via BLE (default PIN often `123456`) can read the device's private key or overwrite the device identity. |

These are addressable independently — patches for CRIT-A, CRIT-B, CRIT-D, CRIT-E, CRIT-G, and CRIT-H are essentially mechanical.

---

## How the protocol works (in 60 seconds)

- **Identity**: Ed25519 keypair (`Identity.cpp`). The "expanded" 64-byte private key (post-SHA-512 hash) is stored, not the 32-byte seed. `IdentityStore` writes `pub_key || prv_key` to LittleFS/SPIFFS unencrypted.
- **Path-hash**: First byte of the public key (`PATH_HASH_SIZE = 1`) — 256-entry namespace; collisions resolved by trying ECDH against every matching contact.
- **Wire packet** (`Packet.h`): `[header][optional 4B transport codes][path_len][path][payload]`, max 184-byte payload, max 64-byte path.
- **Confidentiality**: ECDH(self_priv, peer_pub) → 32-byte shared secret. First 16 bytes are the AES-128 key (used in ECB), all 32 bytes are also the HMAC-SHA-256 key, truncated to **2 bytes**. No nonce / no IV.
- **Adverts**: `[pub_key(32) || timestamp(4) || sig(64) || app_data(≤32)]`, Ed25519-signed by the sender.
- **Channels** ("groups"): pre-shared symmetric key. 1-byte channel id derived as `SHA256(secret)[0]`. No per-sender authentication.
- **Routing**: flood (each repeater appends its 1-byte hash) or direct (path supplied by sender). `SimpleMeshTables` keeps last-128 packet hashes and last-64 ACK CRCs in RAM only.

---

## Critical-severity findings

### CRIT-A. Unauthenticated stack/object overflow in repeater ANON-REQ handlers

**Triggerability:** Remote, **unauthenticated** — single LoRa packet.

`examples/simple_repeater/MyMesh.cpp:147-212` defines `handleAnonRegionsReq`, `handleAnonOwnerReq`, `handleAnonClockReq`. Each reads the first byte of the decrypted request payload and does:

```cpp
reply_path_len       = *data & 63;          // 0..63
reply_path_hash_size = (*data >> 6) + 1;    // 1..4
data++;
memcpy(reply_path, data, ((uint8_t)reply_path_len) * reply_path_hash_size);
```

`reply_path` is a class member declared `uint8_t reply_path[MAX_PATH_SIZE]` (64 bytes, see `MyMesh.h:93`). The product `reply_path_len * reply_path_hash_size` can reach `63 * 4 = 252` bytes — **188 bytes past the buffer**, into adjacent class members (`reply_path_hash_size`, `key_store`, `region_map`, `RateLimiter`s, `neighbours[]`, `telemetry`, `bridge`, the contact ACL, …). On targets where the class instance is heap-adjacent to vtables or function pointers, RCE is plausible; on others it is at minimum a memory-corruption-grade DoS.

`ANON_REQ` packets bring their own ephemeral sender pubkey and the receiver computes ECDH against it, so **no prior pairing or password is required**. The only mitigation today is `anon_limiter.allow()` (4 per 3 min globally), which does not stop a one-packet attack.

**Fix**

```cpp
size_t copy_len = (size_t)reply_path_len * reply_path_hash_size;
if (copy_len > MAX_PATH_SIZE) return 0;
memcpy(reply_path, data, copy_len);
```

Also pass `len` from `onAnonDataRecv` so the handler can verify `copy_len + 1 <= len`.

---

### CRIT-B. Default admin password is `"password"`

**Triggerability:** Remote, **unauthenticated** (knows public key, which is advertised).

- `examples/simple_repeater/MyMesh.cpp:33` — `#define ADMIN_PASSWORD "password"`
- `examples/simple_room_server/MyMesh.h:64` — `#define ADMIN_PASSWORD "password"`

Set into `_prefs.password` at first boot (`simple_repeater/MyMesh.cpp:880`, `simple_room_server/MyMesh.cpp:636`) and remains until explicitly changed via the `password <new>` CLI command. Any attacker can send `ANON_REQ { sender_pub, ECDH-encrypted("<timestamp> password") }` and is granted `PERM_ACL_ADMIN`. Admin perms grant:

- `reboot`, `shutdown`, `time <epoch>`, `clkreboot`
- `start ota` (chains to CRIT-D)
- `set prv.key <hex>` — **rekey the device identity** (chains to H-1 below)
- `password <new>`, `set guest.password <new>`
- `erase` filesystem (gated to serial only — `sender_timestamp == 0` check)
- Region table edits, full radio retuning, repeat-disable

**Fix:** On first boot with no `/com_prefs`, generate a random 8-12 char password, display it on the OLED if present, and print it once on serial. Refuse to start admin auth with the literal default. Same treatment for `_prefs.guest_password` and `bridge_secret`.

---

### CRIT-C. AES-128 ECB + 2-byte HMAC tag

**Triggerability:** Passive on-radio attacker (pattern leak), active attacker (~1/65 536 forgery odds per try, no per-receiver rate limit).

`src/Utils.cpp:30-88`. `Utils::encrypt`/`decrypt` use `AES128::encryptBlock`/`decryptBlock` in a loop — that is raw **ECB**. Partial blocks are **zero-padded** (no PKCS#7). `Utils::encryptThenMAC` produces a 2-byte tag via HMAC-SHA-256 truncated to `CIPHER_MAC_SIZE = 2` (`src/MeshCore.h:16`).

Consequences:

1. **Plaintext equality leak.** Two messages with the same first 16-byte plaintext block under the same key produce identical first ciphertext blocks. Channel messages start with `timestamp(4) || flags(1) || "<sender>: "` (`BaseChatMesh.cpp:463-481`), making same-sender prefix detection trivial to a passive listener.
2. **No semantic security.** Without an IV/nonce, replays are bit-identical and arithmetically detectable.
3. **Forgery odds 1-in-65 536 per attempt.** A remote attacker can mutate ciphertext freely (each mutation produces a new packet hash, bypassing the `hasSeen()` dedup table). With ~1 attempt/second and no receiver-side rate limit, expected first forgery is ~18 hours.
4. **Forgery amplified across the mesh:** repeaters relay packets they cannot decrypt (`Mesh.cpp:142, 197, 222`), so an attacker only needs *any* network member to fail-open.
5. **Same key for HMAC and AES** (`Utils.cpp:35, 67-69`). No KDF separation. Composes with HMAC-then-Encrypt, but eliminates safety margin against future repurposing of the secret.

**Fix:** Move to AES-CTR (or AES-GCM) with a per-packet nonce derived from packet hash + timestamp. Derive `enc_key`, `mac_key`, `nonce_prefix` via HKDF-SHA-256 from the ECDH secret. Extend the tag to at least 8 bytes.

---

### CRIT-D. Open-AP OTA with unsigned firmware

**Triggerability:** Wi-Fi-range attacker once admin issues `start ota`.

`src/helpers/ESP32Board.cpp:13-39`:

```cpp
WiFi.softAP("MeshCore-OTA", NULL);       // <-- no password
...
AsyncWebServer* server = new AsyncWebServer(80);
server->on("/", HTTP_GET, [](...) { ... });
server->on("/log", HTTP_GET, [](...) {   // <-- /packet_log served unauthenticated
  request->send(SPIFFS, "/packet_log", "text/plain");
});
AsyncElegantOTA.begin(server);           // <-- no setAuth()
server->begin();
```

- The SoftAP has no password.
- ElegantOTA accepts unsigned firmware images.
- `/log` exposes `/packet_log`, which may contain `MESH_DEBUG_PRINTLN` lines including failed password attempts (see CRIT-F below) and message metadata.

`NRF52Board::startOTAUpdate` similarly opens the on-chip BLE DFU without Secure DFU configured — accepts unsigned firmware over BLE.

`start ota` requires admin auth — but combined with CRIT-B (default `password`) the chain is fully remote and unauthenticated.

**Fix:**

- Generate a random Wi-Fi password per OTA session; display on serial/OLED.
- `AsyncElegantOTA.setAuth("admin", _prefs.password);` (or a session-specific token).
- Bind the server to the SoftAP interface only.
- Require firmware signature verification (e.g., signed manifest with the project public key embedded in the bootloader).
- Auto-tear-down OTA AP after N minutes.
- On nRF52, integrate Nordic Secure DFU.

---

### CRIT-E. PAYLOAD_TYPE_PATH decryption handler — OOB index from authenticated peer

**Triggerability:** Authenticated peer (any contact / anyone with whom a shared secret exists).

`src/Mesh.cpp:155-164`:

```cpp
int k = 0;
uint8_t path_len  = data[k++];
uint8_t hash_size = (path_len >> 6) + 1;     // 1..4
uint8_t hash_count = path_len & 63;          // 0..63
uint8_t* path = &data[k]; k += hash_size*hash_count;   // up to +252
uint8_t extra_type = data[k++] & 0x0F;
uint8_t* extra = &data[k];
uint8_t extra_len = len - k;                 // signed → uint8 wrap
```

`data` is `uint8_t data[MAX_PACKET_PAYLOAD]` (184 bytes, on the caller's stack). `k` reaches up to `1 + 4·63 + 1 = 254`, past the buffer. `extra_len = len - k` is computed in signed `int` and stored in `uint8_t`; for legal `len = 176, k = 254` this is `-78`, truncated to `178`, then passed to `onPeerPathRecv` along with a pointer that already points outside the buffer.

`Packet::isValidPathLen` exists exactly for this purpose (`Packet.cpp:13-18`) but is not called here. The dispatcher applies it only to the on-wire `path_len`, not the inner (encrypted) path_len.

**Fix:** Immediately after reading `path_len`:

```cpp
if (!mesh::Packet::isValidPathLen(path_len)) break;
size_t need = 1 + (size_t)hash_size*hash_count + 1;
if (need > (size_t)len) break;
int extra_len = len - need + 1;  // or recompute correctly
```

---

### CRIT-F. RNG is non-cryptographic on most platforms

**Triggerability:** Passive observer; in `simple_secure_chat` a key-recovery vector.

`src/helpers/ArduinoHelpers.h:27-35`:

```cpp
class StdRNG : public mesh::RNG {
  void random(uint8_t* dest, size_t sz) override {
    for (int i = 0; i < sz; i++) dest[i] = (::random(0, 256) & 0xFF);
  }
};
```

Arduino's `random()` is a documented non-cryptographic LCG with ~32 bits of state.

Where it's used:
- All examples register `fast_rng` (a `StdRNG`) as the mesh RNG (`companion_radio/main.cpp:128`, `simple_repeater/main.cpp:60`, etc.).
- Mesh retry delays (`Mesh.cpp:20`), CAD retry timing (`Mesh.cpp:30`), random path-return padding (`Mesh.cpp:465`), ACK reply blobs (`BaseChatMesh.cpp:643`), and the BLE PIN randomiser (`companion_radio/MyMesh.cpp:929-940`) draw from this stream.
- `examples/simple_secure_chat/main.cpp:316-322`:
    ```cpp
    ((StdRNG *)getRNG())->begin(millis());
    self_id = mesh::LocalIdentity(getRNG());   // generate Ed25519 keypair
    ```
    The 32-byte Ed25519 seed is fully determined by ~16-20 bits of unknown `millis()` at provisioning time. An attacker who knows roughly when the user first booted/provisioned (purchase date, public mention, etc.) brute-forces the seed in **seconds** and recovers the user's identity private key.

Variant seeds:
- `variants/heltec_v3/target.cpp:42` etc.: `return radio.random(0x7FFFFFFF);` — 31 bits of RF noise via the LoRa chip's randomByte register. Reasonable for a one-time seed but the downstream LCG stream is still predictable from any leaked output.
- `variants/generic_espnow/target.cpp:20`: `return millis() + radio_driver.intID();` — comment in code: `// TODO: where to get some entropy?`. Practically constant across reboots.

For **identity creation** specifically, most variants do use `RadioNoiseListener` (`RadioLibWrappers.h:66-76`) which XORs the LoRa randomByte with `::random()`. SX126x's `randomByte()` reads RSSI noise; quality is implementation-defined and slow but at least not deterministic. `simple_secure_chat` notably does **not** use this path — it uses raw `StdRNG`.

**Fix:** Per-platform CSPRNG:

- ESP32: `esp_fill_random()` (RNG is good only when Wi-Fi or BT is enabled — gate accordingly).
- nRF52: SoftDevice RNG (`sd_rand_application_vector_get`) or `nrf_drv_rng_rand`.
- STM32 (wio-e5, wio-wm1110): hardware `RNG` peripheral.
- RP2040: combine ROSC ring entropy with on-chip TRNG / external seed.
- Combine all into a properly-seeded ChaCha20-DRBG that survives reboot through a small entropy pool persisted to flash (with care for wear).

Remove the `millis()` seeding in `simple_secure_chat`.

---

### CRIT-G. ESP-NOW bridge: repeating-key XOR + div-by-zero

**Triggerability:** Anyone on the bridge's Wi-Fi channel (passive cryptanalysis; one-frame DoS).

`src/helpers/bridges/ESPNowBridge.cpp:96-101`:

```cpp
void ESPNowBridge::xorCrypt(uint8_t *data, size_t len) {
  size_t keyLen = strlen(_prefs->bridge_secret);
  for (size_t i = 0; i < len; i++) {
    data[i] ^= _prefs->bridge_secret[i % keyLen];
  }
}
```

Two distinct problems:

1. **Repeating-key XOR ("Vigenère")** with a 16-byte secret. Trivially broken with one known plaintext stretch (and bridge packets carry mesh packets whose headers are well-known formats). Note that mesh packets carry their own encryption, so this is at best obfuscation, but the docstring calls it "encryption" and operators will mis-trust it.
2. **`strlen()` on a binary field, then `i % keyLen`.** If the user sets `bridge.secret` to empty (`StrHelper::strncpy(... &config[14] ...)` accepts an empty value, `CommonCLI.cpp:710`), `keyLen == 0` and `i % 0` is undefined behaviour. On Xtensa this is a fatal exception. A single received ESP-NOW frame crashes the device.

The default `bridge_secret` is just zeroed-out NodePrefs unless explicitly set, so any device that enables the bridge without first configuring `bridge.secret` will crash on the first received frame.

**Fix:**

- Guard `if (keyLen == 0) return;` in `xorCrypt`.
- In CLI: reject empty `bridge.secret`.
- Document `bridge_secret` as obfuscation (not encryption) — or replace with AES-CCM/GCM with a per-link key.

---

### CRIT-H. `ENABLE_PRIVATE_KEY_{IMPORT,EXPORT}=1` by default

**Triggerability:** Anyone with BLE pairing.

`/home/user/MeshCore/platformio.ini:32-33`:

```
-D ENABLE_PRIVATE_KEY_IMPORT=1   ; NOTE: comment these out for more secure firmware
-D ENABLE_PRIVATE_KEY_EXPORT=1
```

These are referenced in `examples/companion_radio/MyMesh.cpp:1455-1483`. With them set, `CMD_EXPORT_PRIVATE_KEY` returns the 64-byte private key over BLE and `CMD_IMPORT_PRIVATE_KEY` overwrites the device identity from a 64-byte BLE payload (gated only by `validatePrivateKey` integrity check). The default BLE PIN on many variants is `123456`.

A user who pairs a malicious app, or an attacker who gets BLE pairing (e.g., visitors), can exfiltrate the identity key and impersonate the device on the mesh forever.

**Fix:** Default these to `0`. Move the export/import to a "developer mode" that requires holding a hardware button at boot, or print a one-time consent prompt on the OLED before serving each request.

---

## High-severity findings

### H-1. Remote `set prv.key` permits identity hijack

`src/helpers/CommonCLI.cpp:523-535`. Unlike `get prv.key` (line 756, gated on `sender_timestamp == 0`), the setter has no serial-only guard. A remote admin (incl. default-password attacker per CRIT-B) can replace the device's Ed25519 identity over the air. After reboot, every contact's prior shared secret is invalidated; the legitimate operator is locked out of their own device.

**Fix:** `if (sender_timestamp != 0) { strcpy(reply, "ERR: serial only"); return; }` around the `set prv.key` branch.

---

### H-2. `tempradio` timeout integer overflow

`src/helpers/CommonCLI.cpp:269-283` parses `timeout_mins` via `atoi` with only `> 0` lower-bound. Caller does `revert_radio_at = futureMillis(2000 + timeout_mins * 60 * 1000);`. With `timeout_mins ≈ 2_000_000_000`, the int32 multiplication wraps; revert timer either fires immediately or never. A remote admin can knock the device onto an arbitrary frequency for an arbitrary duration.

**Fix:** Clamp to a sane maximum (e.g., 1440 min). Use `(uint32_t)timeout_mins * 60u * 1000u`.

---

### H-3. Failed-password attempts logged in plaintext

`examples/simple_repeater/MyMesh.cpp:108`: `MESH_DEBUG_PRINTLN("Invalid password: %s", data);`
`examples/simple_sensor/SensorMesh.cpp:343` similar.

When `MESH_DEBUG` is on (typical for dev builds), failed-attempt plaintext lands in `/packet_log` which is then exposed over the open OTA AP (CRIT-D).

**Fix:** Log only the source pubkey prefix + a hash of the attempt; or remove the `%s` payload.

---

### H-4. Private keys and admin shared-secrets stored plaintext on flash

- `src/helpers/IdentityStore.cpp:45-93` writes `pub_key || prv_key` to `<dir>/<name>.id` unencrypted.
- `src/helpers/ClientACL.cpp:55-78` writes each contact's `pub_key`, `permissions`, `out_path`, **and `shared_secret`** to `/s_contacts` unencrypted. `load()` then *recomputes* `shared_secret` from `pub_key` (line 43), so the on-disk copy is redundant — every disk-resident `shared_secret` byte is gratuitous attack surface.
- `src/helpers/CommonCLI.cpp:144` writes `_prefs.password` and `_prefs.guest_password` in cleartext.

Physical access to the chip (SWD/JTAG, or flash chip readback) yields the operator's identity key and every admin client's keying material, which is sufficient to decrypt all historical traffic with those contacts (no PFS — see C-2).

**Fix:**

- Stop writing `shared_secret` to disk (recompute on load).
- Hash passwords with a slow KDF (argon2id / scrypt / PBKDF2 with high iteration count).
- Where the platform supports it, wrap the on-flash blob with a hardware-bound key (nRF52 CC310, STM32 OTP-keyed AES, ESP32 flash encryption with eFuse keys).

---

### H-5. Strcmp password comparison is a timing oracle

`examples/simple_repeater/MyMesh.cpp:102, 104`; `examples/simple_room_server/MyMesh.cpp:327, 330`. `strcmp` short-circuits on first mismatching byte. With no rate limit on login attempts on either example (only the anonymous-clock/regions/owner paths are rate-limited), and the reply-emission being roughly proportional to internal CPU time (response sent shortly after comparison), a remote attacker can mount a byte-by-byte timing attack.

**Fix:** Constant-time compare: e.g., `crypto_verify_16(pad_to_16(input), pad_to_16(stored))`. Add per-source rate limit (5 failed attempts → 60 minute lockout).

---

### H-6. Admin password echoed on change

`src/helpers/CommonCLI.cpp:284-288`: `sprintf(reply, "password now: %s", _prefs->password);` returns the new admin password.
`src/helpers/CommonCLI.cpp:754-755`: `get guest.password` echoes the guest password.
`src/helpers/CommonCLI.cpp:841-842`: `get bridge.secret` echoes the bridge secret.

The reply is wrapped in the per-peer ECDH-encrypted response, so passive on-air capture doesn't immediately decrypt it. But the cleartext sits in RAM and (with debug logging on) may land in `/packet_log`, which is then exposed via the open OTA AP (CRIT-D).

**Fix:** Reply `OK`. For confirmation, echo only the first byte and length.

---

### H-7. No advert-freshness check; RTC bootstrap trusts contacts

`src/Mesh.cpp:241-278`: signatures are checked but there is no upper bound on advert `timestamp`. `src/helpers/BaseChatMesh.cpp:117-120`: per-contact replay check is `timestamp <= last_advert_timestamp` — once `last_advert_timestamp = 0xFFFFFFFF` is accepted, that contact's adverts are DoS'd until 2106.
`BaseChatMesh.cpp:58-68` (`bootstrapRTCfromContacts`): uses the largest contact `lastmod` as the basis for the local RTC. An attacker who pushes an advert with `timestamp = 0xFFFFFFFE` from a forged identity poisons the RTC.

**Fix:** Reject adverts more than `+24h` in the future relative to the current RTC; cap stored `last_advert_timestamp` at `now + slack`.

---

### H-8. ACL persistence not removed by factory reset

`src/helpers/ClientACL.cpp:80-88` defines `clear()`, but no caller in `CommonCLI::handleCommand` invokes it from the `erase` / `formatFileSystem` path. After erase, the filesystem is wiped but `clients[]` and its in-RAM secrets remain until reboot. If a malicious admin issued `erase` and then read flash post-erase, they'd find the keys gone — but the SoftAP / serial CLI still has live access to admin-issued commands operating on the in-RAM table.

**Fix:** Have `formatFileSystem` (or a new `factory reset` CLI) call `acl.clear()`, then explicitly zero `_prefs.password`, `_prefs.guest_password`, `_prefs.bridge_secret`, then reboot.

---

### H-9. Wi-Fi serial interface has no app-layer auth and an infinite-loop sink

`src/helpers/esp32/SerialWifiInterface.cpp` accepts the first TCP connection on `port` (typically 5000) with no app-token, no TLS. The Wi-Fi PSK is the only barrier; on a shared/guest network or rogue AP, anyone can issue every `CMD_*` frame, including (under CRIT-H) `CMD_EXPORT_PRIVATE_KEY` and `CMD_REBOOT`.

Same file lines 131-141: oversized-frame and wrong-type-frame branches each contain:

```cpp
while (frame_length > 0) {
  uint8_t skip[1];
  int skipped = client.read(skip, 1);
  frame_length -= skipped;
}
```

If `client.read` returns 0 (no data ready) or -1 (error), `frame_length` either never decreases or *increases*. Combined with disconnection mid-drain, this can spin the loop indefinitely.

**Fix:** Require an `app_token` handshake (mac-style with `_prefs.password`-derived key) before accepting `CMD_*`. Replace the drain loop with a single `client.flush()` / `client.stop()` on protocol error.

---

### H-10. Group-channel messages have no per-sender authentication

`src/Mesh.cpp:215-240`, `src/helpers/BaseChatMesh.cpp:856-891`. Channel "secret" is a PSK used directly as the AES + HMAC key. The 1-byte channel ID is `SHA256(secret)[0]`. Any current or former group member can:

- Impersonate any user inside the channel by including any `"name: text"` body.
- Replay any past message (subject only to the volatile 128-entry dedup table).
- Decrypt all past traffic (no forward secrecy).

**Fix:** Sign group messages with the sender's Ed25519 key (64-byte sig in payload). For PFS, layer a Signal-style double-ratchet over the existing group channel.

---

### H-11. Reply-path overflow surface from `applyAnonReply` (companion radio) — same family as CRIT-A

`examples/companion_radio/MyMesh.cpp:198, 380` and `DataStore.cpp:291`: `contact.name` is read or copied as exactly 32 bytes with no null-terminator forcing. `MyMesh.cpp:380` later does `strcpy(p->name, contact.name)` which is vulnerable to overflow into adjacent `AdvertPath` fields if `contact.name` has no in-range null.

**Fix:** Always `StrHelper::strncpy(dest, src, sizeof(dest));` (null-terminates) and `c.name[31] = 0` post-read.

---

### H-12. `Mesh::onRecvPacket` TRACE handler: `uint8_t len` underflow

`src/Mesh.cpp:41-66`. After PR #2532 widened `offset` to `uint16_t`, the related `uint8_t len = pkt->payload_len - i;` still truncates: if `payload_len < 9`, `len` wraps to ~255. The subsequent `offset >= len` check is then bypassed, and `isHashMatch(&pkt->payload[i + offset], 1 << path_sz)` reads up to 8 bytes from a position past `payload_len`. Because `payload[]` is fixed-size 184 bytes the read is in-bounds-of-struct but reads stale data — minor info leak, plus routing-decision corruption.

Also: the first 9 bytes (`trace_tag`, `auth_code`, `flags`) are read without a `payload_len >= 9` precondition.

**Fix:** `if (pkt->payload_len < 9) return ACTION_RELEASE;` then use `int len = (int)pkt->payload_len - i;`. Require `i + offset + (1 << path_sz) <= pkt->payload_len`.

---

## Medium-severity findings

### M-1. `Packet::readFrom` length is `uint8_t`; bridge passes `uint16_t` len

`src/helpers/bridges/RS232Bridge.cpp:87`: `pkt->readFrom(_rx_buffer + 4, len);` — `len` is `uint16_t` up to 256. The `uint8_t` parameter truncates `len == 256` to 0 (rejected by `readFrom`'s early return), and `len == 257+` is already rejected upstream. Silent truncation; harmless today but brittle.

**Fix:** Change `Packet::readFrom` to take `uint16_t` or `size_t`.

---

### M-2. `cmd_frame[len] = 0` is in-bounds only because `cmd_frame` is `MAX_FRAME_SIZE + 1`

`examples/companion_radio/MyMesh.cpp:1019, 1071, 1504, 1776`. `cmd_frame` is sized `MAX_FRAME_SIZE + 1 = 173`. All current serial interfaces bound `len <= 172`. Future +1 mistake → 1-byte overflow.

**Fix:** Either `if (len > MAX_FRAME_SIZE) return;` at the top of `handleCmdFrame`, or `cmd_frame[len <= MAX_FRAME_SIZE ? len : MAX_FRAME_SIZE] = 0;`.

---

### M-3. `AdvertDataParser` reads `app_data[0]` (and up to ~12 more bytes) without length checks

`src/helpers/AdvertDataHelpers.cpp:29-59`. The first byte is read unconditionally; conditional reads based on `_flags` proceed before the single tail check `if (app_data_len >= i)`. The buffer is `pkt->payload[]` (184 bytes), so the read stays in struct bounds — it's a stale-data read, not a crash. The receiver then runs the rest of the parser on contents that may be partly leftover from a previous packet (since `obtainNewPacket` doesn't zero the payload). Minor information leak; subtle integrity bug.

**Fix:** Validate `app_data_len` upfront; bail if any required field would read past it.

---

### M-4. `setperm` accepts 1-byte pubkey prefix for delete

`src/helpers/ClientACL.cpp:121-143`: guest-perm path looks up via `memcmp(pubkey, ..., key_len)` where `key_len` can be as small as 1. Operator mistake (`setperm 01 0`) silently deletes the first contact whose pubkey starts with `0x01`.

**Fix:** Require at least 8 bytes for delete; echo the matched pubkey in the reply for confirmation.

---

### M-5. Room server: authenticated `READ_WRITE` user can DoS post history

`examples/simple_room_server/MyMesh.cpp:41-51, 461-471`; `MyMesh.h:67-68` (`MAX_UNSYNCED_POSTS = 32`). With the shared `guest_password` (`PERM_ACL_READ_WRITE`), a single client can flood the 32-entry cyclic post queue, evicting messages before peers sync them. No per-author rate limit.

**Fix:** Per-author rate limit (1 post / 10s) and per-author quota of the queue (e.g., max 4 unsynced posts per author).

---

### M-6. `last_timestamp` not persisted → cross-reboot replay window

`src/helpers/ClientACL.h:21` notes `last_timestamp` is `(transient)`. `ClientACL::save` does not write it. After reboot the field is 0 for every contact, opening a replay window equal to the time between the captured login and the legitimate client's next packet.

**Fix:** Persist `last_timestamp` per client; or move to a challenge-response login (server sends a one-shot nonce, client signs).

---

### M-7. `putClient` eviction may evict an admin

`src/helpers/ClientACL.cpp:97-119`. `ClientInfo* oldest = &clients[MAX_CLIENTS - 1];` defaults to the last slot regardless of admin status. The loop tries to find a non-admin to evict but if **every** slot is an admin and no non-admin is found in the iteration, the default is returned even though it is an admin.

**Fix:** Initialise `oldest = nullptr`; if no candidate found, reject the new login.

---

### M-8. `handleAnonOwnerReq` discloses `owner_info` to any peer with ECDH

`examples/simple_repeater/MyMesh.cpp:166-184`. The flow does not require a password — any ECDH-capable peer (which is every node) gets `<node_name>\n<owner_info>` back. `owner_info` may contain operator contact details, callsigns, addresses.

**Fix:** Add a `discloseOwnerInfo` boolean to `NodePrefs`, default off; require a password to override.

---

### M-9. `data[len] = 0` adjacent to fixed buffers (room, repeater)

`examples/simple_room_server/MyMesh.cpp:314, 439`; `examples/simple_repeater/MyMesh.cpp:572, 698`. Today bounded by encryption max, but brittle if MAX_PACKET_PAYLOAD changes.

**Fix:** `if (len < sizeof(data_buf)) data[len] = 0;` or +1 sentinel byte.

---

### M-10. `validatePrivateKey` is an integrity check, not a security check

`src/Identity.cpp:51-93`. Performs an ECDH consistency check against a hard-coded "test client" keypair and rejects all-zero shared secrets and `pub[0] == 0x00 || 0xFF`. This catches truncated/corrupted keys but does *not* validate origin. Callers that infer "valid private key ⇒ generated by us / safe" are mistaken.

**Fix:** Rename to `validatePrivateKeyConsistency`; document semantics; add comment to all callers.

---

### M-11. ANON_REQ authenticates "some keypair", not the named sender

`src/Mesh.cpp:188-214`. The `sender_pub_key` in the packet is whatever the sender chose; ECDH against it produces a usable shared secret, and the MAC proves only that whoever sent it knows `sender_pub_key`'s private half. For `BaseChatMesh::sendLogin` this is fine, but downstream code that treats the `sender` Identity as "the user with this pubkey" is implicitly assuming a property that ANON_REQ does not provide.

**Fix:** Document that `sender` in `onAnonDataRecv` is unverified-as-identity; require a real-login (REQ_TYPE) before granting any persistent state changes.

---

### M-12. Trace `auth_code` is an unauthenticated cookie

`src/Mesh.cpp:42-66, 593-607`. The 4-byte `auth_code` is attacker-choosable; it's not signed, hashed, or HMACed. An attacker can spoof trace responses that match in-flight tags, deanonymising network topology to the spoofer.

**Fix:** Compute `auth_code` as truncated `HMAC(initiator_id_key, nonce || path_template)`; verify on response.

---

### M-13. Hash dedup state is RAM-only; `restoreFrom`/`saveTo` are never called

`src/helpers/SimpleMeshTables.h:9-111`. `_hashes[128 × 8]` and `_acks[64]` are reset on every boot. Post-reboot, an attacker who recorded old packets can replay them; first-path-wins logic (`Mesh.cpp:138`) lets the attacker pre-position bad path info.

**Fix:** Persist the tables to flash with a small `lazy_save_delay` (similar to `dirty_contacts_expiry`). Use a larger ACK table (e.g., 512 entries).

---

### M-14. `nextInt` is biased modulo

`src/Utils.cpp:11-15`: `(num % (_max - _min)) + _min`. Classic modulo bias when range isn't a power of two — and `_max - _min` is not checked for under/overflow. Not security-critical but a correctness footgun.

**Fix:** Rejection sampling.

---

## Low / informational findings

- **L-1.** `Utils::fromHex` silently treats non-hex chars as `0` (`Utils.cpp:111-115`). Hex parsing of attacker-supplied strings (e.g. `set prv.key`) won't reject garbage outside of length, only nibble-mapping.
- **L-2.** `Utils::isHexChar` works correctly (`hexVal('0') == 0`, otherwise returns `> 0` for hex digits and `0` for non-digits, caught by `c == '0'`). Confusing, but correct.
- **L-3.** Many CLI handlers use prefix `memcmp` matching (e.g., `memcmp(command, "advert", 6) == 0`). Future commands starting with the same prefix would shadow; today no clashes exist.
- **L-4.** `tx` power value (`set tx`) is stored as `int8_t` after `atoi`. Out-of-range values truncate (e.g. `atoi("200") → 200 → int8_t 0xC8 → -56`), then `_callbacks->setTxPower(_prefs->tx_power_dbm);` applies that — radio drivers typically clamp internally, but worth being explicit.
- **L-5.** `Identity::Identity(const char* pub_hex)` (`Identity.cpp:13-15`) doesn't zero `pub_key` before parsing, and ignores the return of `fromHex`. A bad hex string leaves `pub_key` uninitialised. No external caller passes attacker-controlled hex today.
- **L-6.** `IdentityStore::load(... display_name, max_name_sz)` writes `display_name[n-1] = 0` with `n = max_name_sz` capped at 32. If `max_name_sz == 0`, this writes one byte before the buffer. All current callers pass 32; latent bug.
- **L-7.** `_atoi` (`CommonCLI.cpp:12-19`) doesn't detect overflow; `99999999999` wraps. Mitigated by downstream range clamps in most cases.
- **L-8.** `loadPrefsInt` doesn't reset fields on short reads; if `/com_prefs` is truncated, late-struct fields hold initial RAM values (mostly zero-initialised from `_prefs` default, but `node_name` may end up without a null terminator if a partial write occurred).
- **L-9.** `memcmp(hmac, src, 2)` in `Utils::MACThenDecrypt` is not constant-time. With only 2 bytes the leak is negligible (~10 cycles).
- **L-10.** Stack VLA in `SerialWifiInterface::checkRecvFrame` (line 90): `uint8_t pkt[3+len];` with `len ≤ MAX_FRAME_SIZE = 172`. ~175 bytes on stack; OK on ESP32 but a portability landmine.
- **L-11.** Ed25519 implementation in `lib/ed25519/` is Orson Peters (2015). `verify.c:54-56` rejects only the upper-bits clamp on `S` — does NOT reject `S >= L` (curve order). Practical impact: signature malleability. Mostly irrelevant for MeshCore's uses, but worth knowing. The project also notes a memory-corruption bug was found in `ed25519_verify` (commented out at `Identity.cpp:17-23`) — they migrated verify to rweather's `Ed25519::verify`, but **sign and key exchange still use orlp**. Mixing implementations can produce subtle interop bugs around edge inputs.
- **L-12.** `lib/ed25519/ge.c` `ge_scalarmult_base` is not constant-time. For physically-accessible devices (which is most LoRa nodes), an attacker with EM/timing probes can recover signing-key bits during advert generation.
- **L-13.** `BaseChatMesh::importContact` calls `getTables()->clear(pkt)` (`BaseChatMesh.cpp:533-546`), bypassing replay protection for imported contacts.
- **L-14.** `BLE_PIN_CODE = 123456` is the literal default in **every** variant `platformio.ini` that uses BLE. Only `companion_radio` randomises it at runtime, and only when the device has a display *and* the compile-time default is exactly 123456 (`MyMesh.cpp:929-940`).

---

## Putting it together: end-to-end attack chains

### Chain A — One-packet remote stack smash on every repeater

CRIT-A standalone. Requires only RF range and the target's advertised pubkey. Single ANON_REQ packet → out-of-bounds write of attacker-controlled bytes into class-member memory. Severity rated Critical even before considering RCE feasibility.

### Chain B — Full mesh takeover

1. CRIT-B (default password `"password"`) ⇒ admin in one packet to any repeater/room server.
2. CRIT-D (open OTA AP) ⇒ upload arbitrary firmware → persistent compromise.
3. Repeat across the mesh.

### Chain C — Identity recovery (simple_secure_chat users)

CRIT-F (`millis()`-seeded LCG → Ed25519 seed) → seed brute-force in <1s on a laptop. Attacker forks the victim's identity.

### Chain D — Mass passive surveillance

CRIT-C (ECB + 16-bit MAC) lets a passive attacker (one node) recover plaintext prefix equality and detect message structure across all DM and group traffic on shared channels.

### Chain E — Identity theft via BLE

CRIT-H (`ENABLE_PRIVATE_KEY_EXPORT=1` default) + L-14 (BLE PIN `123456`) ⇒ pair, request `CMD_EXPORT_PRIVATE_KEY`, walk away with the device's signing key.

### Chain F — Flash-extraction yields the network

H-4 (plaintext keys at rest) ⇒ physical theft / chip readback ⇒ identity key + every contact's `shared_secret` + group PSKs ⇒ decrypt all historical traffic, impersonate device.

---

## Prioritised remediation roadmap

1. **Patch CRIT-A** (single-line `if` in three handlers). Trivial, blocks one-packet RCE.
2. **Default `ENABLE_PRIVATE_KEY_{IMPORT,EXPORT}=0`** in root `platformio.ini`. Trivial.
3. **Remove the literal default password.** Generate-on-first-boot, display on serial/OLED.
4. **Authenticate OTA** (HTTP basic auth + signed firmware on ESP32; Secure DFU on nRF52). Auto-tear-down after N minutes.
5. **Gate `set prv.key` to local serial** (mirror `get prv.key`).
6. **Switch wire crypto** to AES-GCM (or ChaCha20-Poly1305) with HKDF-derived `enc_key`/`mac_key`/`nonce_prefix` and a tag ≥ 8 bytes.
7. **Per-platform CSPRNG** replacing `StdRNG` for mesh-wide use. Remove `millis()` seeding in `simple_secure_chat`.
8. **Persist `SimpleMeshTables`** to flash; persist `ClientInfo::last_timestamp`.
9. **Constant-time password compare** and per-source login rate limit.
10. **Stop storing `shared_secret` to disk**; hash passwords; encrypt-at-rest where the platform allows.
11. **Group-channel message signing** (per-sender Ed25519 sig in payload) — minimal change, eliminates impersonation.
12. **Bound or unify `Packet::readFrom` to `uint16_t`**, and add `Packet::isValidPathLen` check inside the PATH decryption handler (CRIT-E).
13. **Reject empty `bridge.secret`** and guard `xorCrypt` against `keyLen == 0` (CRIT-G).
14. **Cap advert future-time**; cap stored `last_advert_timestamp`; bound RTC bootstrap.
15. **Audit MESH_DEBUG output** — remove `%s` for any field that may contain credentials.

---

## Appendix A — File inventory of cited code

- `src/MeshCore.h`
- `src/Utils.{h,cpp}`
- `src/Identity.{h,cpp}`
- `src/Mesh.{h,cpp}`
- `src/Packet.{h,cpp}`
- `src/Dispatcher.{h,cpp}`
- `src/helpers/IdentityStore.cpp`
- `src/helpers/ClientACL.{h,cpp}`
- `src/helpers/SimpleMeshTables.h`
- `src/helpers/TransportKeyStore.cpp`
- `src/helpers/CommonCLI.{h,cpp}`
- `src/helpers/AdvertDataHelpers.{h,cpp}`
- `src/helpers/BaseChatMesh.cpp`
- `src/helpers/ArduinoHelpers.h`
- `src/helpers/ArduinoSerialInterface.cpp`
- `src/helpers/radiolib/RadioLibWrappers.h`
- `src/helpers/bridges/ESPNowBridge.cpp`
- `src/helpers/bridges/RS232Bridge.{h,cpp}`
- `src/helpers/esp32/SerialBLEInterface.cpp`
- `src/helpers/esp32/SerialWifiInterface.cpp`
- `src/helpers/nrf52/SerialBLEInterface.cpp`
- `src/helpers/ESP32Board.cpp`
- `examples/companion_radio/MyMesh.{h,cpp}`, `main.cpp`, `DataStore.cpp`
- `examples/simple_repeater/MyMesh.{h,cpp}`, `main.cpp`, `RateLimiter.h`
- `examples/simple_room_server/MyMesh.{h,cpp}`, `main.cpp`
- `examples/simple_secure_chat/main.cpp`
- `examples/simple_sensor/SensorMesh.cpp`
- `lib/ed25519/sign.c`, `verify.c`, `keypair.c`, `key_exchange.c`, `ge.c`
- `platformio.ini`
- `variants/*/target.cpp`, `variants/*/platformio.ini`

---

## Appendix B — Severity legend

- **Critical**: Remote unauthenticated memory corruption, identity-level key recovery, or trivial admin takeover.
- **High**: Remote authenticated memory corruption, key/credential exposure, or significant trust-boundary bypass.
- **Medium**: Local privilege issues, configuration-dependent crashes, partial information disclosure, replay windows, eviction quirks.
- **Low / Informational**: Latent bugs, brittle invariants, deprecated patterns, defence-in-depth gaps.
