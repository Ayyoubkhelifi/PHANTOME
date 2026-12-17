"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import {
  DEFAULT_ADMIN_CREDENTIAL,
  formatMacInput,
  generateRp4423AdminPassword,
  generateWifiPasswordFromSsid,
} from "../lib/fiberhome";

const FIRMWARES = [
  {
    id: "rp4421",
    label: "RP4421",
    short: "Legacy default",
    method: "default",
    badge: "Community-reported",
    badgeTone: "amber",
  },
  {
    id: "rp4422",
    label: "RP4422",
    short: "Default password",
    method: "default",
    badge: "Verified on RP4422",
    badgeTone: "green",
  },
  {
    id: "rp4423",
    label: "RP4423",
    short: "MAC-derived",
    method: "mac",
    badge: "CVE-2026-37752",
    badgeTone: "blue",
  },
];

const MAC_EXAMPLE = "BC:46:32:4A:94:30";
const SSID_EXAMPLES = ["fh_a1f9d1", "fh_e12540_5G"];

function Icon({ name, size = 18, strokeWidth = 1.9 }) {
  const common = {
    width: size,
    height: size,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth,
    strokeLinecap: "round",
    strokeLinejoin: "round",
    "aria-hidden": true,
  };

  switch (name) {
    case "wifi":
      return (
        <svg {...common}>
          <path d="M2.5 8.5a16 16 0 0 1 19 0" />
          <path d="M5.5 12.5a11 11 0 0 1 13 0" />
          <path d="M8.5 16.5a6 6 0 0 1 7 0" />
          <circle cx="12" cy="20" r="1" fill="currentColor" stroke="none" />
        </svg>
      );
    case "key":
      return (
        <svg {...common}>
          <circle cx="8" cy="15" r="4" />
          <path d="m11 12 8-8" />
          <path d="m16 7 2 2" />
          <path d="m19 4 2 2" />
        </svg>
      );
    case "router":
      return (
        <svg {...common}>
          <rect x="3" y="13" width="18" height="7" rx="2" />
          <path d="M7 16.5h.01M11 16.5h.01" />
          <path d="M12 13V9" />
          <path d="M8.5 6.5 12 9l3.5-2.5" />
        </svg>
      );
    case "copy":
      return (
        <svg {...common}>
          <rect x="9" y="9" width="11" height="11" rx="2" />
          <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
        </svg>
      );
    case "check":
      return (
        <svg {...common}>
          <path d="m4 12.5 5 5L20 6.5" />
        </svg>
      );
    case "shield":
      return (
        <svg {...common}>
          <path d="M12 3 5 6v5c0 4.5 2.8 8 7 10 4.2-2 7-5.5 7-10V6l-7-3Z" />
          <path d="m9 12 2 2 4-4" />
        </svg>
      );
    case "bolt":
      return (
        <svg {...common}>
          <path d="M13 2 4.5 13.5H11L10 22l8.5-11.5H12L13 2Z" />
        </svg>
      );
    case "info":
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9" />
          <path d="M12 11v5" />
          <path d="M12 8h.01" />
        </svg>
      );
    case "arrow":
      return (
        <svg {...common}>
          <path d="M5 12h14" />
          <path d="m14 7 5 5-5 5" />
        </svg>
      );
    case "external":
      return (
        <svg {...common}>
          <path d="M14 4h6v6" />
          <path d="M20 4 11 13" />
          <path d="M18 14v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4" />
        </svg>
      );
    default:
      return null;
  }
}

async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to legacy copy path.
  }

  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.top = "-1000px";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.focus();
  textarea.select();

  try {
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    document.body.removeChild(textarea);
  }
}

function CopyButton({ certKey, value, copiedKey, onCopy, label }) {
  const isCopied = copiedKey === certKey;

  return (
    <button
      type="button"
      className={`copy-btn${isCopied ? " is-copied" : ""}`}
      onClick={() => onCopy(certKey, value)}
      aria-label={isCopied ? `${label} copied` : `Copy ${label}`}
    >
      <Icon name={isCopied ? "check" : "copy"} size={15} strokeWidth={2.1} />
      <span>{isCopied ? "Copied" : "Copy"}</span>
    </button>
  );
}

function CredentialRow({ label, value, isPassword = false, certKey, copiedKey, onCopy }) {
  return (
    <div className="cred-row">
      <div className="cred-main">
        <div className="cred-label">{label}</div>
        <div className={`cred-value${isPassword ? " is-password" : ""}`}>{value}</div>
      </div>
      <CopyButton
        certKey={certKey}
        value={value}
        copiedKey={copiedKey}
        onCopy={onCopy}
        label={label.toLowerCase()}
      />
    </div>
  );
}

export default function Home() {
  const [firmware, setFirmware] = useState("rp4422");
  const [macInput, setMacInput] = useState("");
  const [ssidInput, setSsidInput] = useState("");
  const [ssidTouched, setSsidTouched] = useState(false);
  const [copiedKey, setCopiedKey] = useState(null);
  const copyTimer = useRef(null);

  useEffect(() => {
    return () => {
      if (copyTimer.current) clearTimeout(copyTimer.current);
    };
  }, []);

  const activeFirmware = FIRMWARES.find((item) => item.id === firmware) ?? FIRMWARES[1];

  const macResult = useMemo(() => generateRp4423AdminPassword(macInput), [macInput]);
  const macDigitCount = macInput.replace(/[^0-9a-fA-F]/g, "").length;

  const ssidResult = useMemo(() => generateWifiPasswordFromSsid(ssidInput), [ssidInput]);
  const ssidHasInput = ssidInput.trim().length > 0;
  const ssidInvalid = ssidHasInput && !ssidResult.ok;

  const isDefaultAdmin = activeFirmware.method === "default";

  async function handleCopy(certKey, value) {
    const ok = await copyText(value);
    if (!ok) return;

    setCopiedKey(certKey);
    if (copyTimer.current) clearTimeout(copyTimer.current);
    copyTimer.current = setTimeout(() => setCopiedKey(null), 1800);
  }

  function handleMacChange(event) {
    setMacInput(formatMacInput(event.target.value));
  }

  function handleSsidChange(event) {
    setSsidInput(event.target.value);
  }

  function handleSsidBlur() {
    if (ssidInput.trim()) setSsidTouched(true);
  }

  function handleSsidKeyDown(event) {
    if (event.key === "Enter" && ssidInvalid) setSsidTouched(true);
  }

  return (
    <div className="page-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">
            <Icon name="wifi" size={23} strokeWidth={2.2} />
          </div>
          <div>
            <div className="brand-title">FiberHome PassGen</div>
            <div className="brand-sub">HG6145F1 credential helper</div>
          </div>
        </div>
        <div className="offline-pill">
          <span className="pulse-dot" aria-hidden="true" />
          <span>Runs locally · nothing leaves your browser</span>
        </div>
      </header>

      <section className="hero">
        <div className="eyebrow">
          <span className="eyebrow-line" aria-hidden="true" />
          RG/ONT access toolkit
        </div>
        <h1>
          The <span className="grad-text">right router password</span>, on the first try.
        </h1>
        <p>
          Pick your HG6145F1 firmware to get the correct admin credential, or turn a default{" "}
          <code>fh_</code> Wi-Fi name into its factory passphrase — instantly and offline.
        </p>
      </section>

      <main className="workspace">
        <section className="tool-card" aria-labelledby="admin-heading">
          <div className="card-head">
            <div>
              <div className="card-kicker">Admin access</div>
              <h2 id="admin-heading" className="card-title">
                Admin password
              </h2>
            </div>
            <div className="step-num" aria-hidden="true">
              01
            </div>
          </div>

          <div className="fw-label" id="firmware-label">
            Firmware version
          </div>
          <div className="fw-grid" role="group" aria-labelledby="firmware-label">
            {FIRMWARES.map((item) => {
              const selected = firmware === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`fw-option${selected ? " is-selected" : ""}`}
                  aria-pressed={selected}
                  onClick={() => setFirmware(item.id)}
                >
                  <span className="fw-top">
                    <span className="fw-name">{item.label}</span>
                    <span className="fw-indicator" aria-hidden="true">
                      {selected && <Icon name="check" size={11} strokeWidth={2.8} />}
                    </span>
                  </span>
                  <span className="fw-desc">{item.short}</span>
                </button>
              );
            })}
          </div>

          {isDefaultAdmin ? (
            <div className="result-panel" aria-live="polite">
              <div className="result-top">
                <span className={`badge badge-${activeFirmware.badgeTone}-dark`}>
                  <Icon name="shield" size={13} strokeWidth={2.1} />
                  {activeFirmware.badge}
                </span>
                <span className="result-kind">Static factory default</span>
              </div>

              <CredentialRow
                label="Username"
                value={DEFAULT_ADMIN_CREDENTIAL.username}
                certKey="admin-username"
                copiedKey={copiedKey}
                onCopy={handleCopy}
              />
              <CredentialRow
                label="Admin password"
                value={DEFAULT_ADMIN_CREDENTIAL.password}
                isPassword
                certKey="admin-password"
                copiedKey={copiedKey}
                onCopy={handleCopy}
              />

              <p className="result-caption">
                {firmware === "rp4422"
                  ? "This RP4422 unit accepts the shared FiberHome default — not the RP4423 MAC-derived password."
                  : "The legacy HG6145F1 default credential reported for RP4421."}{" "}
                If your ISP or a previous owner changed it, the default will no longer work.
              </p>
            </div>
          ) : (
            <>
              <div className="field-block">
                <div className="field-label-row">
                  <label className="field-label" htmlFor="mac-address">
                    Router MAC address
                  </label>
                  <button
                    type="button"
                    className="field-action"
                    onClick={() => setMacInput(MAC_EXAMPLE)}
                  >
                    Use example
                  </button>
                </div>
                <div className="input-shell">
                  <span className="input-icon">
                    <Icon name="router" size={19} />
                  </span>
                  <input
                    id="mac-address"
                    className="text-input"
                    type="text"
                    inputMode="text"
                    autoComplete="off"
                    autoCapitalize="characters"
                    spellCheck={false}
                    placeholder={MAC_EXAMPLE}
                    value={macInput}
                    onChange={handleMacChange}
                    aria-describedby="mac-help"
                  />
                </div>
                <p id="mac-help" className="field-hint">
                  {macDigitCount > 0 && macDigitCount < 12
                    ? `${macDigitCount} of 12 hex digits entered — colons are added automatically.`
                    : "Find it on the sticker or Device Info page. Colons are optional."}
                </p>
              </div>

              {macResult ? (
                <div className="result-panel" aria-live="polite">
                  <div className="result-top">
                    <span className="badge badge-blue-dark">
                      <Icon name="shield" size={13} strokeWidth={2.1} />
                      {activeFirmware.badge}
                    </span>
                    <span className="result-kind">Deterministic · per MAC</span>
                  </div>

                  <CredentialRow
                    label="Username"
                    value={macResult.username}
                    certKey="admin-username"
                    copiedKey={copiedKey}
                    onCopy={handleCopy}
                  />
                  <CredentialRow
                    label="Admin password"
                    value={macResult.password}
                    isPassword
                    certKey="admin-password"
                    copiedKey={copiedKey}
                    onCopy={handleCopy}
                  />

                  <div className="formula" aria-label="Derivation formula">
                    <span>MD5</span>
                    <span className="formula-dim">(</span>
                    <span>{macResult.normalizedMac}</span>
                    <span className="formula-accent">+ AEJLY</span>
                    <span className="formula-dim">)</span>
                    <span className="formula-dim">→</span>
                    <span>16-char password</span>
                  </div>

                  <p className="result-caption">
                    Generated locally from your MAC. Works only while the router still uses its
                    RP4423 factory-derived admin password.
                  </p>
                </div>
              ) : (
                <div className="state-panel" aria-live="polite">
                  <span className="state-icon">
                    <Icon name="router" size={22} />
                  </span>
                  <div>
                    <strong>Enter a MAC address to generate</strong>
                    <p>
                      The RP4423 password is derived on-device from your MAC address. We format
                      the address and calculate it as you type.
                    </p>
                  </div>
                </div>
              )}
            </>
          )}
        </section>

        <section className="tool-card tool-card-delay" aria-labelledby="wifi-heading">
          <div className="card-head">
            <div>
              <div className="card-kicker">Wi-Fi access</div>
              <h2 id="wifi-heading" className="card-title">
                Wi-Fi password from SSID
              </h2>
            </div>
            <div className="step-num" aria-hidden="true">
              02
            </div>
          </div>

          <div className="field-block">
            <div className="field-label-row">
              <label className="field-label" htmlFor="ssid-input">
                Default SSID
              </label>
              <span className="field-meta">Starts with fh_</span>
            </div>
            <div className="input-shell">
              <span className="input-icon">
                <Icon name="wifi" size={19} />
              </span>
              <input
                id="ssid-input"
                className="text-input"
                type="text"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="fh_a1f9d1"
                value={ssidInput}
                onChange={handleSsidChange}
                onBlur={handleSsidBlur}
                onKeyDown={handleSsidKeyDown}
                aria-describedby="ssid-help"
                aria-invalid={ssidTouched && ssidInvalid}
              />
            </div>
            {ssidTouched && ssidInvalid ? (
              <p id="ssid-help" className="field-error">
                <Icon name="info" size={14} />
                {ssidResult.error}
              </p>
            ) : (
              <p id="ssid-help" className="field-hint">
                Six hex digits after lowercase <code>fh_</code>. Trailing <code>_5G</code>{" "}
                is ignored.
              </p>
            )}

            <div className="example-row">
              <span>Examples</span>
              {SSID_EXAMPLES.map((example) => (
                <button
                  key={example}
                  type="button"
                  className="example-chip"
                  onClick={() => {
                    setSsidInput(example);
                    setSsidTouched(false);
                  }}
                >
                  {example}
                </button>
              ))}
            </div>
          </div>

          {!ssidHasInput ? (
            <div className="state-panel" aria-live="polite">
              <span className="state-icon">
                <Icon name="wifi" size={22} />
              </span>
              <div>
                <strong>Enter your default SSID</strong>
                <p>
                  Type or paste the Wi-Fi name beginning with <code>fh_</code> to reveal its
                  factory WPA/WPA2 passphrase.
                </p>
              </div>
            </div>
          ) : !ssidResult.ok ? (
            <div className="state-panel state-panel-error" aria-live="polite">
              <span className="state-icon">
                <Icon name="info" size={22} />
              </span>
              <div>
                <strong>That SSID doesn&apos;t match the format yet</strong>
                <p>Expected fh_XXXXXX or fh_XXXXXX_5G, where X is a hex digit (0–9, A–F).</p>
              </div>
            </div>
          ) : (
            <div className="result-panel" aria-live="polite">
              <div className="result-top">
                <span className="badge badge-teal-dark">
                  <Icon name="wifi" size={13} strokeWidth={2.1} />
                  CVE-2025-63353
                </span>
                <span className="result-kind">
                  {ssidResult.has5gSuffix ? "5G suffix ignored" : "SSID-derived PSK"}
                </span>
              </div>

              <CredentialRow
                label="Default Wi-Fi password"
                value={ssidResult.password}
                isPassword
                certKey="wifi-password"
                copiedKey={copiedKey}
                onCopy={handleCopy}
              />

              <div className="formula" aria-label="Derivation formula">
                <span>wlan</span>
                <span className="formula-dim">+</span>
                <span>
                  0xFFFFFF − 0x{ssidResult.hexA.toUpperCase()}
                </span>
                <span className="formula-dim">=</span>
                <span className="formula-accent">
                  0x{ssidResult.hexB.toUpperCase()}
                </span>
              </div>

              <p className="result-caption">
                Published for HG6145F1 devices broadcasting <code>fh_</code> SSIDs. Only valid
                while the router still uses its factory-default Wi-Fi password.
              </p>
            </div>
          )}
        </section>
      </main>

      <section className="reference" aria-labelledby="reference-heading">
        <div className="section-head">
          <div>
            <div className="card-kicker">Method reference</div>
            <h2 id="reference-heading">Three ways an HG6145F1 password is derived</h2>
          </div>
          <p>
            Each firmware generation handles credentials differently. Here&apos;s the quick
            comparison.
          </p>
        </div>

        <div className="method-grid">
          <article className="method-card">
            <div className="method-icon method-icon-amber">
              <Icon name="key" size={19} />
            </div>
            <div className="method-tag">RP4421 · RP4422</div>
            <h3>Shared factory default</h3>
            <p>
              The admin account uses the static FiberHome default{" "}
              <code>%0|F?H@f!berhO3e</code>. It is the same across devices until changed by the
              ISP or owner — and it is not the RP4423 algorithm.
            </p>
            <div className="method-formula">Username: admin · no MAC needed</div>
          </article>

          <article className="method-card">
            <div className="method-icon method-icon-blue">
              <Icon name="shield" size={19} />
            </div>
            <div className="method-tag">RP4423 · CVE-2026-37752</div>
            <h3>MAC-derived admin password</h3>
            <p>
              The admin password is a deterministic 16-character value derived from the router
              MAC with <code>MD5(MAC + &quot;AEJLY&quot;)</code> and a four-class character map.
            </p>
            <div className="method-formula">Unique per MAC · predictable</div>
          </article>

          <article className="method-card">
            <div className="method-icon method-icon-teal">
              <Icon name="wifi" size={19} />
            </div>
            <div className="method-tag">fh_ SSID · CVE-2025-63353</div>
            <h3>Default Wi-Fi passphrase</h3>
            <p>
              For default <code>fh_XXXXXX</code> SSIDs, the WPA/WPA2 PSK is{" "}
              <code>wlan</code> followed by the 24-bit complement of the six SSID hex digits.
            </p>
            <div className="method-formula">wlan + hex(0xFFFFFF − SSID hex)</div>
          </article>
        </div>

        <details className="tech-details">
          <summary>
            <span>Technical notes & verification</span>
            <span className="summary-hint">Accuracy details</span>
          </summary>
          <div className="tech-body">
            <div>
              <h4>Why these results are reliable</h4>
              <ul>
                <li>
                  Every calculation runs locally in your browser using deterministic,
                  dependency-free functions. No MAC address or SSID is sent anywhere.
                </li>
                <li>
                  The RP4423 generator uses the exact published algorithm:{" "}
                  <code>MD5(upper(MAC) + &quot;AEJLY&quot;)</code>, first 20 hex nibbles mapped via{" "}
                  <code>ACDFGHJMNPRSTUWXY</code>, <code>abcdfghjkmpstuwxy</code>,{" "}
                  <code>2345679</code>, <code>!@$&amp;%</code>, then four positions enforced from
                  nibbles 16–19.
                </li>
                <li>
                  The SSID method computes <code>PSK = &quot;wlan&quot; + hex(0xFFFFFF − SSID hex)</code>{" "}
                  as a lowercase, zero-padded six-digit hex string; a trailing <code>_5G</code>{" "}
                  is ignored.
                </li>
                <li>
                  The RP4422 default credential was verified against a live HG6145F1 running
                  RP4422; the RP4423 passwords were rejected by that same device.
                </li>
              </ul>
            </div>
            <div>
              <h4>Good to know</h4>
              <ul>
                <li>
                  Factory-default passwords only work until they are changed. An ISP may also
                  overwrite them through TR-069 provisioning.
                </li>
                <li>
                  If you change the admin or Wi-Fi password, the old default values shown here
                  will stop working.
                </li>
                <li>
                  These are publicly documented credential derivations meant for your own or
                  authorized devices. Use them responsibly.
                </li>
              </ul>
            </div>
          </div>
        </details>
      </section>

      <footer className="footer">
        <p className="footer-note">
          <strong>Use responsibly.</strong> FiberHome PassGen is a local reference tool for
          devices you own or are explicitly authorized to manage. It shows published factory
          defaults and derivations only.
        </p>
        <div className="source-links" aria-label="Sources">
          <span>Sources</span>
          <a
            href="https://github.com/MrSmiiith/hg6145f1-full-access"
            target="_blank"
            rel="noreferrer"
          >
            RP4423 research <Icon name="external" size={12} />
          </a>
          <a
            href="https://github.com/numberonedz/Fiberhome-HG6145F1-DZA-Web-Admin-Pass"
            target="_blank"
            rel="noreferrer"
          >
            RP4423 generator <Icon name="external" size={12} />
          </a>
          <a
            href="https://github.com/theeyepatch07/HG6145F1_PasswordGen/issues/1"
            target="_blank"
            rel="noreferrer"
          >
            RP4422 default note <Icon name="external" size={12} />
          </a>
          <a
            href="https://github.com/zvckster/CVE-2025-63353"
            target="_blank"
            rel="noreferrer"
          >
            CVE-2025-63353 PoC <Icon name="external" size={12} />
          </a>
        </div>
      </footer>
    </div>
  );
}
