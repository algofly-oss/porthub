import axios from "axios";
import { useEffect, useRef, useState } from "react";
import { IconEye, IconEyeOff } from "@tabler/icons-react";
import { Button } from "./button";

export const secretHeaders = (grant) => grant?.token ? { "X-PortHub-Secret-Access": grant.token } : {};
export const verificationRequired = (err) => err?.response?.headers?.["x-porthub-verification-required"] === "true";
export function SecretValue({ label, value, multiline = false }) {
  const [visible, setVisible] = useState(false);
  return <label className="block text-sm font-medium">{label}
    <div className="mt-1 flex items-center gap-1 rounded-md bg-control p-2">
      {multiline && visible ? <textarea aria-label={label} readOnly spellCheck={false} rows={5} value={value} className="min-w-0 flex-1 resize-y !border-0 !bg-transparent !shadow-none focus:!ring-0 font-mono text-sm outline-none" /> : <input aria-label={label} readOnly type={visible ? "text" : "password"} value={value} autoComplete="off" className="min-w-0 flex-1 !border-0 !bg-transparent !shadow-none focus:!ring-0 text-base outline-none sm:text-sm" />}
      <Button type="button" size="icon" variant="ghost" aria-label={`${visible ? "Hide" : "Show"} ${label.toLowerCase()}`} onClick={() => setVisible(!visible)}>{visible ? <IconEyeOff size={18}/> : <IconEye size={18}/>}</Button>
    </div>
  </label>;
}
export default function SecretAccess({ scope, onVerified, onCancel }) {
  const [method, setMethod] = useState("");
  const [proof, setProof] = useState("");
  const [visible, setVisible] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const request = useRef(null);
  useEffect(() => {
    const controller = new AbortController();
    setProof(""); setMethod(""); setError("");
    axios.get("/api/auth/secret-access", { signal: controller.signal }).then(({data}) => setMethod(data.method)).catch(e => { if (!controller.signal.aborted) setError("Could not load verification settings. Close and try again."); });
    return () => { controller.abort(); request.current?.abort(); };
  }, [scope]);
  async function verify() {
    if (busy || !method || !proof) return;
    const controller = new AbortController(); request.current = controller;
    setBusy(true); setError("");
    try {
      const {data} = await axios.post("/api/auth/secret-access", {scope, proof}, {signal:controller.signal});
      if (!controller.signal.aborted) { setProof(""); onVerified(data); }
    } catch(e) {
      if (!controller.signal.aborted) { setProof(""); setError(typeof e?.response?.data?.detail === "string" ? e.response.data.detail : "Could not verify your identity."); }
    } finally { if (!controller.signal.aborted) setBusy(false); }
  }
  return <div className="space-y-3 rounded-lg bg-control/50 p-3" role="group" aria-label="Verify identity">
    <p className="text-sm text-muted-foreground">{method === "totp" ? "Enter the current six-digit code from your authenticator to reveal credentials." : method === "password" ? "Enter your PortHub account password to reveal credentials." : "Loading verification settings…"}</p>
    {method && <label className="block text-sm font-medium">{method === "totp" ? "Authenticator code" : "Account password"}
      <div className="mt-1 flex items-center rounded-md bg-control p-2">
        <input autoFocus aria-label={method === "totp" ? "Authenticator code" : "Account password"} type={method === "totp" || visible ? "text" : "password"} inputMode={method === "totp" ? "numeric" : "text"} autoComplete={method === "totp" ? "one-time-code" : "current-password"} maxLength={method === "totp" ? 6 : 256} value={proof} onChange={e => setProof(e.target.value)} onKeyDown={e => { if(e.key === "Enter") { e.preventDefault(); e.stopPropagation(); verify(); } }} className="min-w-0 flex-1 !border-0 !bg-transparent !shadow-none focus:!ring-0 text-base outline-none sm:text-sm" />
        {method === "password" && <Button type="button" size="icon" variant="ghost" aria-label={visible ? "Hide account password" : "Show account password"} onClick={() => setVisible(!visible)}>{visible ? <IconEyeOff size={18}/> : <IconEye size={18}/>}</Button>}
      </div>
    </label>}
    {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
    <div className="flex justify-end gap-2">
      <Button type="button" size="sm" variant="ghost" onClick={onCancel}>Cancel</Button>
      <Button type="button" size="sm" disabled={busy || !method || !proof} onClick={verify}>{busy ? "Verifying…" : "Verify and reveal"}</Button>
    </div>
  </div>;
}
