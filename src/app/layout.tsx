import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "PausePoint — Pause. Verify. Protect.",
  description:
    "AI-powered message investigation tool to spot suspicious SMS, WhatsApp messages, bank alerts, courier penalties, and job scams before you click, reply, or pay.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-[#060B16] text-slate-100 antialiased selection:bg-amber-400/30 selection:text-amber-100">
        {children}
      </body>
    </html>
  );
}
