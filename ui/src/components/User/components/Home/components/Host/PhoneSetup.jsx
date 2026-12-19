import { useEffect, useRef, useState } from "react";
import axios from "axios";
import { QRCodeSVG } from "qrcode.react";
import { Button } from "@/components/ui/button";
import { secretHeaders } from "@/components/ui/secret-access";
import useToast from "@/shared/hooks/useToast";

export default function PhoneSetup({ host, os, grant }) {
  const [ticket, setTicket] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [manual, setManual] = useState(false);
  const request = useRef(null);
  const toast = useToast();
  const url = os === "android"
    ? process.env.NEXT_PUBLIC_PORTHUB_ANDROID_URL || "https://github.com/algofly-oss/porthub/releases/download/mobile-v0.1.1/PortHub-0.1.1-arm64-v8a.apk"
    : process.env.NEXT_PUBLIC_PORTHUB_IOS_URL;
  useEffect(() => () => request.current?.abort(), []);
  useEffect(() => {
    if (!ticket) return;
    function expire() {
      if (Date.now() < ticket.until) return;
      setTicket(null);
      setError("Code expired. Create another code if your phone hasn’t joined.");
    }
    const timer = setTimeout(expire, Math.max(0, ticket.until - Date.now()) + 50);
    document.addEventListener("visibilitychange", expire);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", expire);
    };
  }, [ticket]);
  async function issue() {
    request.current = new AbortController();
    setBusy(true);
    setError("");
    setManual(false);
    const start = Date.now();
    try {
      const { data } = await axios.post("/api/access/private/peers", { machine_id: host.id },
        { headers: secretHeaders(grant), signal: request.current.signal });
      if (!/^https:\/\/[^/?#@]+\/install\/[a-zA-Z0-9]{32}$/.test(data.install_url || "")) {
        setError("Use a PortHub gateway with HTTPS and phone enrollment enabled.");
        return;
      }
      setTicket({ link: data.install_url, name: data.hostname, until: start + data.expires_in * 1000 });
    } catch (e) {
      setError(e.response?.status === 409 ? "This machine may already be enrolled. Create a new machine for each phone." :
        "Couldn’t create a code. Check machine access and try again.");
    } finally { setBusy(false); }
  }

  if (host.deviceBinding === "bound" || host.deviceBinding === "pending") {
    return <p className="text-sm">Create a new machine for this phone. This machine already has a device binding.</p>;
  }
  return <section className="space-y-3 rounded-lg border border-border p-4 text-sm">
    <div>
      <h4 className="font-medium">Connect {host.name} to PortHub</h4>
      {url?.startsWith("https://") ?
        <a href={url} className="text-primary underline" target="_blank" rel="noreferrer">{os === "android" ? "Download Android APK" : "Install PortHub"}</a> :
        <p className="text-muted-foreground">Ask your administrator for the {os === "android" ? "Android app" : "TestFlight invitation"}.</p>}
    </div>
    {ticket ? <div className="flex flex-wrap items-center gap-4">
      <div className="rounded-lg bg-white p-3"><QRCodeSVG value={ticket.link} size={160} marginSize={4} title="Single-use phone enrollment" /></div>
      <div className="min-w-0 flex-1 basis-44 space-y-2">
        <p className="break-all font-medium">{ticket.name}</p>
        <p>In PortHub, tap <strong>Scan QR code</strong>. On the same phone, copy the device link below, paste it into <strong>Device link</strong> and tap <strong>Use link</strong>.</p>
        <p className="text-xs text-muted-foreground">Single use. Expires in 10 minutes. Keep this code private.</p>
        <Button type="button" variant="secondary" onClick={async () => {
          try { await navigator.clipboard.writeText(ticket.link); toast.success("Device link copied"); }
          catch { setManual(true); }
        }}>Copy device link</Button>
        {manual && <input autoFocus readOnly aria-label="Device link" className="w-full rounded bg-control p-2" value={ticket.link} onFocus={e => e.target.select()} />}
      </div>
    </div> : <>
      <p>Already installed? Create a QR code, then scan it in PortHub or copy the device link on this phone.</p>
      <Button type="button" disabled={busy} onClick={issue}>{busy ? "Creating…" : "Create QR code"}</Button>
    </>}
    <p className="text-muted-foreground">Confirm the server, tap <strong>Add phone</strong>, then <strong>Connect</strong>. Allow the VPN request when prompted.</p>
    {error && <p role="alert" className="text-red-500">{error}</p>}
  </section>;
}
