import "./globals.css";

export const metadata = {
  title: "PHANTOM — HG6145F1 Credential Generator",
  description:
    "Generate FiberHome HG6145F1 admin credentials by firmware (RP4421, RP4422, RP4423) and derive the default Wi-Fi password from an fh_ SSID. Runs locally in your browser.",
  applicationName: "PHANTOM",
  keywords: [
    "PHANTOM",
    "FiberHome",
    "HG6145F1",
    "RP4422",
    "RP4423",
    "CVE-2026-37752",
    "CVE-2025-63353",
    "password generator",
  ],
};

export const viewport = {
  themeColor: "#050607",
  colorScheme: "dark",
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
