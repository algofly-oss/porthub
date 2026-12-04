import axios from "axios";
import { useEffect, useRef, useState } from "react";
import SecretAccess, { SecretValue, secretHeaders } from "@/components/ui/secret-access";
import { Button } from "@/components/ui/button";

export default function SavedCredentials({ hostId }) {
  const [asking, setAsking] = useState(false);
  const [entries, setEntries] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const controller = useRef(null);
  const timer = useRef(null);
  function clear() {
    controller.current?.abort(); clearTimeout(timer.current);
    setEntries(null); setAsking(false); setError(""); setBusy(false);
  }
  useEffect(() => () => { controller.current?.abort(); clearTimeout(timer.current); }, [hostId]);
  async function reveal(grant) {
    const c = new AbortController(); controller.current?.abort(); controller.current = c;
    setAsking(false); setBusy(true); setError("");
    // Start expiry before fetching; a delayed response must not outlive its grant.
    timer.current = setTimeout(clear, Math.max(0, grant.expiresAt - Date.now()));
    try {
      const {data} = await axios.get(`/api/ssh-hosts/${encodeURIComponent(hostId)}/credentials`, {headers: secretHeaders(grant), signal:c.signal});
      if (!c.signal.aborted) setEntries(data.entries);
    } catch(e) { if (!c.signal.aborted) setError(typeof e?.response?.data?.detail === "string" ? e.response.data.detail : "Could not reveal saved credentials."); }
    finally { if (!c.signal.aborted) setBusy(false); }
  }
  function download(value, name) {
    const url = URL.createObjectURL(new Blob([value], {type:"text/plain;charset=utf-8"}));
    const a = document.createElement("a"); a.href = url; a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return <section className="space-y-3 border-t border-border pt-3" aria-label="Saved credentials">
    <div className="flex items-center justify-between gap-2"><span className="text-sm font-medium">Saved credentials</span><Button type="button" size="sm" variant="secondary" disabled={busy} onClick={() => { if(entries || asking) clear(); else { setError(""); setAsking(true); } }}>{busy ? "Loading…" : entries || asking ? "Lock credentials" : "Reveal credentials"}</Button></div>
    {asking && <SecretAccess scope={`ssh-host:${hostId}`} onVerified={reveal} onCancel={clear}/>}
    {entries && <><p className="text-xs text-muted-foreground">Hidden again after five minutes or when you close these settings.</p>{entries.map(({hopIndex,credential:c}) => {
      const prefix = hopIndex === null ? "destination" : `jump-${hopIndex+1}`;
      return <div key={prefix} className="space-y-2">
        {entries.length > 1 && <p className="text-sm font-medium">{hopIndex === null ? "Destination" : `Jump host ${hopIndex+1}`}</p>}
        {c.password && <SecretValue label="Saved SSH password" value={c.password}/>}
        {c.passphrase && <SecretValue label="Saved key passphrase" value={c.passphrase}/>}
        {c.privateKey && <><SecretValue label="Saved private key" value={c.privateKey} multiline/><Button type="button" size="sm" variant="secondary" onClick={() => download(c.privateKey,`porthub-${prefix}-private-key.${c.privateKey.includes("BEGIN OPENSSH") ? "key" : "pem"}`)}>Download private key</Button></>}
        {c.certificate && <><SecretValue label="Saved SSH certificate" value={c.certificate} multiline/><Button type="button" size="sm" variant="secondary" onClick={() => download(c.certificate,`porthub-${prefix}-cert.pub`)}>Download certificate</Button></>}
      </div>;
    })}</>}
    {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
  </section>;
}
