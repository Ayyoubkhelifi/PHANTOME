"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import {
  DEFAULT_ADMIN_CREDENTIAL,
  RP4423_SUPERADMIN_USERNAME,
  formatMacInput,
  generateRp4423AdminPassword,
  generateWifiPasswordFromSsid,
} from "../lib/fiberhome";

const FIRMWARES = [
  { id: "rp4421", label: "RP4421" },
  { id: "rp4422", label: "RP4422" },
  { id: "rp4423", label: "RP4423" },
];

async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to the legacy path.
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

function CopyButton({ copyKey, value, label, copiedKey, onCopy }) {
  const copied = copiedKey === copyKey;

  return (
    <button
      type="button"
      className={`copy${copied ? " is-copied" : ""}`}
      onClick={() => onCopy(copyKey, value)}
      aria-label={copied ? `${label} copied` : `Copy ${label}`}
    >
      {copied ? "COPIED" : "COPY"}
    </button>
  );
}

function ResultRow({ label, value, isKey = false, copyKey, copiedKey, onCopy }) {
  return (
    <div className="row">
      <div className="row-main">
        <span className="row-label">{label}</span>
        <span className={`row-value${isKey ? " is-key" : ""}`}>{value}</span>
      </div>
      <CopyButton
        copyKey={copyKey}
        value={value}
        label={label.toLowerCase()}
        copiedKey={copiedKey}
        onCopy={onCopy}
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

  const macResult = useMemo(() => generateRp4423AdminPassword(macInput), [macInput]);
  const ssidResult = useMemo(() => generateWifiPasswordFromSsid(ssidInput), [ssidInput]);

  const isMacFirmware = firmware === "rp4423";
  const ssidHasInput = ssidInput.trim().length > 0;
  const ssidInvalid = ssidHasInput && !ssidResult.ok;

  async function handleCopy(copyKey, value) {
    const ok = await copyText(value);
    if (!ok) return;

    setCopiedKey(copyKey);
    if (copyTimer.current) clearTimeout(copyTimer.current);
    copyTimer.current = setTimeout(() => setCopiedKey(null), 1600);
  }

  function handleMacChange(event) {
    setMacInput(formatMacInput(event.target.value));
  }

  function handleSsidBlur() {
    if (ssidInput.trim()) setSsidTouched(true);
  }

  return (
    <div className="app">
      <header className="header">
        <div className="brand">
          <img
            className="brand-mark"
            src="/phantom.png"
            alt=""
            width="46"
            height="46"
            draggable="false"
          />
          <div className="brand-id">
            <span className="wordmark">PHANTOM</span>
            <span className="brand-sub">HG6145F1</span>
          </div>
        </div>
        <div className="header-actions">
          <span className="local-tag">
            <span className="local-dot" aria-hidden="true" />
            LOCAL
          </span>
          <a
            className="download"
            href="/phantom-lab.apk"
            download="phantom-lab.apk"
            aria-label="Download PHANTOM LAB for Android (APK)"
            title="Download PHANTOM LAB for Android (APK)"
          >
            <svg
              className="download-icon"
              viewBox="0 0 24 24"
              width="15"
              height="15"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M12 3v12" />
              <path d="m7 10 5 5 5-5" />
              <path d="M5 21h14" />
            </svg>
          </a>
        </div>
      </header>

      <main className="grid">
        <section className="panel" aria-labelledby="admin-title">
          <div className="panel-head">
            <h2 className="panel-title" id="admin-title">
              Admin password
            </h2>
            <span className="panel-tag">{isMacFirmware ? "MAC-DERIVED" : "DEFAULT"}</span>
          </div>

          <div className="firmware" role="group" aria-label="Firmware version">
            {FIRMWARES.map((item) => {
              const active = firmware === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`fw${active ? " is-active" : ""}`}
                  aria-pressed={active}
                  onClick={() => setFirmware(item.id)}
                >
                  {item.label}
                </button>
              );
            })}
          </div>

          {isMacFirmware ? (
            <>
              <label className="field" htmlFor="mac-address">
                <span className="field-label">MAC address</span>
                <span className="input-wrap">
                  <span className="input-prompt" aria-hidden="true">
                    &gt;
                  </span>
                  <input
                    id="mac-address"
                    className="input"
                    type="text"
                    inputMode="text"
                    autoComplete="off"
                    autoCapitalize="characters"
                    spellCheck={false}
                    placeholder="BC:46:32:4A:94:30"
                    value={macInput}
                    onChange={handleMacChange}
                  />
                </span>
              </label>

              {macResult ? (
                <>
                  <div className="result" aria-live="polite">
                    <ResultRow
                      label="Admin username"
                      value={macResult.username}
                      copyKey="admin-user"
                      copiedKey={copiedKey}
                      onCopy={handleCopy}
                    />
                    <ResultRow
                      label="Superadmin username"
                      value={RP4423_SUPERADMIN_USERNAME}
                      copyKey="superadmin-user"
                      copiedKey={copiedKey}
                      onCopy={handleCopy}
                    />
                    <ResultRow
                      label="Password"
                      value={macResult.password}
                      isKey
                      copyKey="admin-pass"
                      copiedKey={copiedKey}
                      onCopy={handleCopy}
                    />
                  </div>
                  <p className="note">Same password for both logins.</p>
                </>
              ) : !macInput ? (
                <p className="empty">Enter a MAC address to generate.</p>
              ) : null}
            </>
          ) : (
            <>
              <div className="result" aria-live="polite">
                <ResultRow
                  label="Username"
                  value={DEFAULT_ADMIN_CREDENTIAL.username}
                  copyKey="admin-user"
                  copiedKey={copiedKey}
                  onCopy={handleCopy}
                />
                <ResultRow
                  label="Password"
                  value={DEFAULT_ADMIN_CREDENTIAL.password}
                  isKey
                  copyKey="admin-pass"
                  copiedKey={copiedKey}
                  onCopy={handleCopy}
                />
              </div>
              <p className="note">Factory default. May be changed by the ISP.</p>
            </>
          )}
        </section>

        <section className="panel" aria-labelledby="wifi-title">
          <div className="panel-head">
            <h2 className="panel-title" id="wifi-title">
              Wi-Fi password
            </h2>
            <span className="panel-tag">SSID-DERIVED</span>
          </div>

          <label className="field" htmlFor="ssid-input">
            <span className="field-label">Default SSID</span>
            <span className="input-wrap">
              <span className="input-prompt" aria-hidden="true">
                &gt;
              </span>
              <input
                id="ssid-input"
                className="input"
                type="text"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="fh_a1f9d1"
                value={ssidInput}
                onChange={(event) => setSsidInput(event.target.value)}
                onBlur={handleSsidBlur}
                aria-describedby="ssid-help"
                aria-invalid={ssidTouched && ssidInvalid}
              />
            </span>
          </label>

          {ssidTouched && ssidInvalid ? (
            <p className="error" id="ssid-help">
              {ssidResult.error}
            </p>
          ) : (
            <p className="hint" id="ssid-help">
              fh_XXXXXX or fh_XXXXXX_5G
            </p>
          )}

          {ssidResult.ok ? (
            <div className="result" aria-live="polite">
              <ResultRow
                label="WPA key"
                value={ssidResult.password}
                isKey
                copyKey="wifi-key"
                copiedKey={copiedKey}
                onCopy={handleCopy}
              />
            </div>
          ) : !ssidHasInput ? (
            <p className="empty">Enter the default SSID to derive its key.</p>
          ) : null}
        </section>
      </main>

      <footer className="footer">
        Use only on devices you own or are authorized to manage.
      </footer>
    </div>
  );
}
