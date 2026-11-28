import { useState } from "react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";

export function CodeField({
  code,
  setCode,
  recovery = false,
  autoFocus = false,
}) {
  return (
    <label className="block text-sm font-medium">
      {recovery ? "Recovery code" : "Authenticator code"}
      <Input
        autoFocus={autoFocus}
        required
        inputMode={recovery ? "text" : "numeric"}
        autoComplete="one-time-code"
        autoCapitalize="characters"
        spellCheck={false}
        value={code}
        onChange={(e) =>
          setCode(recovery ? e.target.value : e.target.value.replace(/\s/g, ""))
        }
        pattern={recovery ? undefined : "[0-9]{6}"}
        maxLength={recovery ? 32 : 6}
        placeholder={recovery ? "XXXX-XXXX-XXXX-XXXX" : "6-digit code"}
        className="mt-2 font-mono text-base tracking-wider"
      />
    </label>
  );
}
export default function SecondFactor({ onVerify, onCancel }) {
  const [code, setCode] = useState(""),
    [recovery, setRecovery] = useState(false),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  async function submit(e) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await onVerify(code.trim());
    } catch (err) {
      setCode((current) => (current === code ? "" : current));
      const detail = err?.response?.data?.detail;
      setError(
        typeof detail === "string"
          ? detail
          : "Could not verify the code. Try again.",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="w-full">
      <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">
        Verify your identity
      </h1>
      <p className="mb-6 mt-2 text-sm leading-6 text-muted-foreground">
        {recovery
          ? "Enter one of the recovery codes you saved when setting up your authenticator."
          : "Enter the six-digit PortHub code from your authenticator app."}
      </p>
      <form onSubmit={submit} className="space-y-4">
        <CodeField
          key={String(recovery)}
          autoFocus
          code={code}
          setCode={setCode}
          recovery={recovery}
        />
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
        <Button
          type="submit"
          className="w-full"
          disabled={busy || !code.trim()}
        >
          {busy ? "Verifying…" : "Verify and sign in"}
        </Button>
      </form>
      <div className="mt-3 flex flex-wrap justify-between gap-2">
        <Button
          size="sm"
          variant="ghost"
          disabled={busy}
          onClick={() => {
            setRecovery(!recovery);
            setCode("");
            setError("");
          }}
        >
          {recovery ? "Use authenticator code" : "Use a recovery code"}
        </Button>
        <Button size="sm" variant="ghost" disabled={busy} onClick={onCancel}>
          Back to sign in
        </Button>
      </div>
    </div>
  );
}
