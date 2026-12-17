import "./globals.css";

export const metadata = {
  title: "FiberHome PassGen — HG6145F1 Admin & Wi-Fi Password Tool",
  description:
    "Generate FiberHome HG6145F1 admin passwords by firmware (RP4421, RP4422, RP4423) and derive the default Wi-Fi password from an fh_ SSID. Runs instantly in your browser.",
  applicationName: "FiberHome PassGen",
  keywords: [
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
  themeColor: "#0f172a",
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
