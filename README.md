# PHANTOM (FiberHome PassGen)

PHANTOM is a small, fast Next.js app that gives you the correct **FiberHome HG6145F1** credentials on the first try. It was previously named FiberHome PassGen; the interface was rebuilt as a dark-only, logo-led tool while keeping the same generators and tests.

1. **Admin password by firmware** — pick `RP4421`, `RP4422`, or `RP4423` and get the matching credential.
   - **RP4421 / RP4422:** shared FiberHome factory default (`admin` / `%0|F?H@f!berhO3e`). No separate RP4422 superadmin login is included.
   - **RP4423:** 16-character per-device password derived from the router MAC address (`CVE-2026-37752`). The same password is used by both `admin` and `superadmin`.
2. **Wi-Fi password from the default SSID** — type a default `fh_XXXXXX` / `fh_XXXXXX_5G` SSID and get its factory WPA/WPA2 passphrase (`CVE-2025-63353`).

Everything runs locally in the browser. No MAC address, SSID, or password is ever sent to a server, and the app makes no network requests at runtime.

---

## Quick start

Requires **Node.js 20.9+** (developed on Node 24) and npm.

```bash
npm install
npm run dev
```

Open <http://localhost:3000>.

| Command | What it does |
|---|---|
| `npm run dev` | Start the development server at `http://localhost:3000` |
| `npm run build` | Create an optimized production build |
| `npm run start` | Serve the production build |
| `npm test` | Run the accuracy test suite (no extra dependencies) |

---

## How to use

1. **Admin password**
   - Find your firmware version on the router's **Device Info** page (or sticker).
   - Select `RP4421`, `RP4422`, or `RP4423`.
   - For `RP4423`, type or paste the router MAC address — colons are added automatically and the password is calculated live. `bc46324a9430`, `BC-46-32-4A-94-30`, and `BC:46:32:4A:94:30` all work.
   - `RP4423` shows both usernames, `admin` and `superadmin`. The generated password is shared by both logins; there is no second superadmin password.
   - Use the **Copy** buttons to grab either username or the password.
2. **Wi-Fi password**
   - Enter the default Wi-Fi name shown on the sticker, e.g. `fh_a1f9d1` or `fh_e12540_5G`.
   - The trailing `_5G` / `_5g` is ignored; hex digits are case-insensitive.
   - Invalid input shows inline guidance instead of guessing.

Samples:

| Firmware | Input | Username | Password |
|---|---|---|---|
| RP4421 / RP4422 | — | `admin` | `%0|F?H@f!berhO3e` |
| RP4423 | `BC:46:32:4A:94:30` | `admin` | `@2AcANs&$Mpc4pdS` |
| RP4423 | `BC:46:32:4A:94:33` | `admin` | `d95Gc&s6MaMd&YMd` |
| `fh_` SSID | `fh_a1f9d1` | — | `wlan5e062e` |
| `fh_` SSID | `fh_e12540_5G` | — | `wlan1edabf` |

On `RP4423`, the generated password also works with username `superadmin`.

> Defaults only work while the router still uses its factory password. If the ISP or a previous owner changed it (including via TR-069), these values will be rejected.

---

## Algorithms

### RP4421 / RP4422 — shared FiberHome default

```text
Username: admin
Password: %0|F?H@f!berhO3e
```

- No MAC address is used; the credential is a static factory default shared across devices.
- Verified live against the RP4422 unit (`WKE2.094.424A01`, software `RP4422`): `login_result: 0`, admin role `"2"`.
- The RP4422 unit rejected the RP4423 MAC-derived passwords (`login_result: 4`), and also rejected `superadmin` with the static default password.
- No separate RP4422 superadmin credential or derivation is documented. The RP4422 web UI contains generic client code for role `"4"` (`superadmin`), but its live session was role `"2"` (admin). A public browser-console trick that changes `gLoginUser` only manipulates client-side menu checks; it is not a router login and does not create a server-side superadmin session.
- See [`../fiberhome_admin_password_resolution_report.md`](../fiberhome_admin_password_resolution_report.md) for the full investigation.

### RP4423 — MAC-derived admin password (`CVE-2026-37752`)

```text
digest = MD5(UPPERCASE_MAC + "AEJLY")
vals   = first 20 hex nibbles of digest          # vals[0..19]

UPPER  = "ACDFGHJMNPRSTUWXY"
LOWER  = "abcdfghjkmpstuwxy"
DIGIT  = "2345679"
SYMBOL = "!@$&%"

for i in 0..15:
    v = vals[i]
    v % 4 == 0 -> UPPER[(v * 2) % 17]
    v % 4 == 1 -> LOWER[(v * 2 + 1) % 17]
    v % 4 == 2 -> DIGIT[6 - (v % 7)]
    v % 4 == 3 -> SYMBOL[4 - (v % 5)]

# Guarantee one character from each class at positions derived from vals[16..19]
p0 = (vals[16] + 1) % 16
p1 = (vals[17] + 1) % 16   # advance on collision with p0
p2 = (vals[18] + 1) % 16   # advance on collision with p0, p1
p3 = (vals[19] + 1) % 16   # advance on collision with p0, p1, p2

password[p0] = UPPER[(vals[16] * 2) % 17]
password[p1] = LOWER[(vals[17] * 2 + 1) % 17]
password[p2] = DIGIT[6 - (vals[18] % 7)]
password[p3] = SYMBOL[4 - (vals[19] % 5)]
```

The MAC is normalized to uppercase colon-separated form before hashing. The app ships its own dependency-free MD5 (RFC 1321), tested against Node's `crypto.createHash("md5")`.

#### RP4423 superadmin login

RP4423 has a superadmin role (`4` in its web UI, alongside admin role `2`). Its login name is `superadmin` and it uses the **same MAC-derived password** as `admin`; there is no separate superadmin password algorithm.

- The public `sapgen.page.gd` "SuperAdmin" generator was compared directly with this app's `generateRp4423AdminPassword`: **2,003 of 2,003 MACs matched** (3 fixed + 2,000 random).
- Community RP4423 tooling (Socratech's custom WebUI, CodexTech0X's utility) uses the same generator for the `superadmin` account.
- Caveat: the password derivation match is verified at code level, and the `superadmin` username comes from RP4423 community tooling and UI role mapping. The `superadmin` login has not been live-tested on a physical RP4423 in this workspace.

### Default Wi-Fi passphrase from `fh_` SSID (`CVE-2025-63353`)

```text
SSID format:  fh_<HEX_A>            or  fh_<HEX_A>_5G
PSK        =  "wlan" + lowercase_hex(0xFFFFFF - HEX_A)   # zero-padded to 6 hex digits
```

- `hex_a` is the six hex characters after `fh_`; `_5G` / `_5g` is ignored.
- The complement can also be written as `0xFFFFFF ^ HEX_A`.
- Example: `fh_a1f9d1` → `0xFFFFFF − 0xA1F9D1 = 0x5E062E` → `wlan5e062e`.

---

## Accuracy & verification

`npm test` validates:

- The built-in MD5 against RFC 1321 test vectors and Node's `crypto` across block boundaries, random ASCII, and multi-byte input.
- The RP4423 generator against the two MAC addresses tested during the investigation and against an independent reference implementation (ported from the published Python tool) for 1,000 random MACs.
- That every RP4423 output is 16 characters long, uses only the allowed alphabet, and contains all four character classes.
- The RP4423 superadmin username constant (`superadmin`); the UI displays it alongside `admin` with one shared password.
- MAC normalization/formatting and rejection of malformed MACs.
- Wi-Fi SSID vectors, suffix handling, case-insensitivity, zero-padding boundaries (`fh_ffffff` → `wlan000000`, `fh_000000` → `wlanffffff`), and 1,000 random SSIDs against the complement formula.
- Rejection of malformed SSIDs.

Current result: **17 test groups passing, 0 failing.**

> Note: the generated RP4423 passwords for the two MACs above were tested against an RP4422 router and correctly rejected, because that device runs RP4422. The RP4423 algorithm itself is reproduced from the published tool and cross-checked independently; it has not been tested on a physical RP4423 unit in this workspace.

---

## Project structure

```text
fiberhome-passgen/
├── public/
│   └── phantom.png          # PHANTOM logo used in the header (resized from Logo Phantom.png)
├── scripts/
│   └── test.mjs             # Accuracy tests (node:assert + node:crypto only)
├── src/
│   ├── app/
│   │   ├── globals.css      # Dark-only theme built from the logo palette (plain CSS)
│   │   ├── icon.png         # Favicon generated from the logo
│   │   ├── layout.jsx       # Root layout + metadata
│   │   └── page.jsx         # UI (client component)
│   └── lib/
│       └── fiberhome.js     # Pure generators: MD5, MAC helpers, RP4423, SSID PSK
├── Logo Phantom.png         # Original logo source file
├── package.json
└── README.md
```

The interface uses only the logo palette: near-black surfaces (`#050607`), neon cyan (`#0AE6DA`, sampled from the logo outline) and silver (`#DEDFE6`, sampled from the wordmark). There is no light theme.

Dependencies are intentionally minimal: only `next`, `react`, and `react-dom`. The password logic has zero dependencies and no build step, so it is easy to audit.

---

## Sources

- **RP4423 research / CVE-2026-37752:** [MrSmiiith/hg6145f1-full-access](https://github.com/MrSmiiith/hg6145f1-full-access)
- **RP4423 generator (algorithm reference):** [numberonedz/Fiberhome-HG6145F1-DZA-Web-Admin-Pass](https://github.com/numberonedz/Fiberhome-HG6145F1-DZA-Web-Admin-Pass)
- **RP4423 superadmin login (shared password):** [sapgen.page.gd](https://sapgen.page.gd/), [dexter21767/socratech-webui-hg6145f1](https://github.com/dexter21767/socratech-webui-hg6145f1), [CodexTech0X/FiberhomeConfigUtility](https://github.com/CodexTech0X/FiberhomeConfigUtility)
- **RP4422 default credential note:** [theeyepatch07/HG6145F1_PasswordGen issue #1](https://github.com/theeyepatch07/HG6145F1_PasswordGen/issues/1)
- **CVE-2025-63353 (SSID-derived Wi-Fi PSK):** [Zvckster/CVE-2025-63353](https://github.com/Zvckster/CVE-2025-63353) and [NVD CVE-2025-63353](https://nvd.nist.gov/vuln/detail/CVE-2025-63353)
- **Full live investigation:** [`../fiberhome_admin_password_resolution_report.md`](../fiberhome_admin_password_resolution_report.md)

---

## Use responsibly

This tool shows publicly documented factory defaults and derivations for FiberHome HG6145F1 devices. Use it only on devices you own or are explicitly authorized to manage. Change default admin and Wi-Fi passwords after logging in.
