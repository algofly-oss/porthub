import axios from "axios";
import { useEffect, useRef, useState } from "react";
import { QRCodeSVG } from "qrcode.react";
import apiRoutes from "@/shared/routes/apiRoutes";
import { copyText } from "@/shared/utils/clipboard";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { CodeField } from "@/components/Account/SecondFactor";

const WAIT = 12000;
const base = apiRoutes.twoFactor;
const titles = {
  enroll: "Set up an authenticator",
  confirm: "Connect your authenticator",
  recovery: "Replace recovery codes",
  disable: "Turn off two-factor authentication",
  codes: "Save your recovery codes",
};
export default function TwoFactor() {
  const [status, setStatus] = useState(null),
    [loadError, setLoadError] = useState(""),
    [retry, setRetry] = useState(0);
  const [step, setStep] = useState(""),
    [setup, setSetup] = useState(null),
    [codes, setCodes] = useState([]);
  const [password, setPassword] = useState(""),
    [code, setCode] = useState(""),
    [recovery, setRecovery] = useState(false),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(""),
    [copied, setCopied] = useState(false);
  const operation = useRef(null);
  const [notice, setNotice] = useState("");
  useEffect(() => () => {
    operation.current?.abort();
    operation.current = null;
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    setLoadError("");
    axios
      .get(base, { signal: controller.signal, timeout: WAIT })
      .then(({ data }) => {
        if (!controller.signal.aborted) setStatus(data);
      })
      .catch(() => {
        if (!controller.signal.aborted)
          setLoadError("Could not load two-factor settings.");
      });
    return () => controller.abort();
  }, [retry]);
  function reset(next = "") {
    setStep(next);
    setSetup(null);
    setCodes([]);
    setPassword("");
    setCode("");
    setRecovery(false);
    setCopied(false);
    setError("");
  }
  async function submit(e) {
    e.preventDefault();
    if (operation.current) return;
    let controller = new AbortController();
    operation.current = controller;
    setNotice("");
    setBusy(true);
    setError("");
    try {
      const { data } = await axios.post(
        base + "/" + step,
        step === "confirm"
          ? { code }
          : step === "enroll"
            ? { password }
            : { password, code },
        { signal: controller.signal, timeout: WAIT },
      );
      if (operation.current !== controller) return;
      if (step === "enroll") {
        setSetup(data);
        setPassword("");
        setStep("confirm");
      } else if (step === "confirm" || step === "recovery") {
        reset("codes");
        setCodes(data.recoveryCodes);
        setStatus({
          enabled: true,
          recoveryCodesRemaining: data.recoveryCodes.length,
        });
      } else {
        reset();
        setStatus({ enabled: false, recoveryCodesRemaining: 0 });
      }
    } catch (err) {
      if (operation.current !== controller) return;
      const detail = err.response?.data?.detail;
      if (err.response && err.response.status < 500) {
        setError(typeof detail === "string" ? detail : "Could not update two-factor authentication.");
        return;
      }
      // The server may have committed the change before its reply was lost.
      // Never repeat a one-time verification or recovery-code rotation automatically.
      controller = new AbortController();
      operation.current = controller;
      setBusy("checking");
      try {
        const { data: current } = await axios.get(base, { signal: controller.signal, timeout: 5000 });
        if (operation.current !== controller) return;
        setStatus(current);
        if (step === "confirm" && current.enabled) {
          reset();
          setNotice("Two-factor authentication is enabled. Use Replace recovery codes to save a new set.");
        } else if (step === "disable" && !current.enabled) {
          reset();
          setNotice("Two-factor authentication is off.");
        } else {
          setError(step === "recovery" ? "The recovery codes could not be retrieved. Generate a fresh set when you are ready." :
            "The request was interrupted. You can try again with a current code or cancel setup.");
        }
      } catch {
        if (operation.current === controller)
          setError("The request was interrupted and the current status could not be checked. Reopen security settings to check before trying again.");
      }
    } finally {
      if (operation.current === controller) {
        operation.current = null;
        setBusy(false);
      }
    }
  }
  async function copy() {
    try {
      await copyText(codes.join("\n"));
      setCopied(true);
    } catch {
      setError("Select the codes and copy them manually.");
    }
  }
  function download() {
    const url = URL.createObjectURL(
      new Blob([codes.join("\n") + "\n"], { type: "text/plain;charset=utf-8" }),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = "porthub-recovery-codes.txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <div className="space-y-3">
      {loadError ? (
        <p role="alert" className="text-sm text-destructive">
          {loadError}{" "}
          <Button
            size="sm"
            variant="ghost"
            onClick={() => setRetry((n) => n + 1)}
          >
            Retry
          </Button>
        </p>
      ) : !status ? (
        <p role="status" className="text-sm text-muted-foreground">
          Loading…
        </p>
      ) : (
        <>
          <p className="text-sm font-medium">
            {status.enabled ? "Enabled" : "Off"}
            {status.enabled && (
              <span className="ml-2 font-normal text-muted-foreground">
                {status.recoveryCodesRemaining} recovery codes remaining
              </span>
            )}
          </p>
          <div className="flex flex-wrap gap-2">
            {status.enabled ? (
              <>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => reset("recovery")}
                >
                  Replace recovery codes
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => reset("disable")}
                >
                  Turn off two-factor authentication
                </Button>
              </>
            ) : (
              <Button size="sm" onClick={() => reset("enroll")}>
                Set up authenticator
              </Button>
            )}
          </div>
        </>
      )}
      {notice && <p role="status" className="text-sm text-muted-foreground">{notice}</p>}
      {step && (
        <Dialog
          opened
          title={titles[step]}
          onClose={() => {
            if (!busy && step !== "codes") reset();
          }}
          withCloseButton={!busy && step !== "codes"}
          closeOnEscape={!busy && step !== "codes"}
          closeOnClickOutside={false}
        >
          {step === "codes" ? (
            <div className="space-y-4">
              <p className="text-sm text-muted-foreground">
                Keep these single-use codes somewhere safe. You can use one to
                sign in if you lose access to your authenticator. They are shown
                once.
              </p>
              <ul
                aria-label="Recovery codes"
                className="grid grid-cols-1 gap-x-3 gap-y-1 rounded-lg bg-control p-3 font-mono text-xs min-[380px]:grid-cols-2"
              >
                {codes.map((c) => (
                  <li key={c}>{c}</li>
                ))}
              </ul>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="secondary" onClick={download}>
                  Download codes
                </Button>
                <Button size="sm" variant="outline" onClick={copy}>
                  {copied ? "Copied" : "Copy codes"}
                </Button>
              </div>
              <Button onClick={() => reset()}>I saved my codes</Button>
            </div>
          ) : (
            <form onSubmit={submit} className="space-y-4">
              {step === "confirm" && setup ? (
                <>
                  <p className="text-sm text-muted-foreground">
                    Scan this code with your authenticator app, then enter the
                    six-digit code it generates.
                  </p>
                  <QRCodeSVG
                    role="img"
                    title="Authenticator setup QR code"
                    value={setup.uri}
                    size={192}
                    marginSize={4}
                    className="mx-auto max-w-full rounded-md"
                  />
                  <details>
                    <summary className="cursor-pointer text-sm font-medium">
                      Enter a setup key instead
                    </summary>
                    <code className="mt-2 block select-all break-all rounded bg-control p-3 text-xs">
                      {setup.secret}
                    </code>
                  </details>
                </>
              ) : (
                <>
                  <p className="text-sm text-muted-foreground">
                    {step === "enroll"
                      ? "Confirm your password to set up an authenticator."
                      : step === "disable"
                        ? "Confirm your password and a code to remove this sign-in step."
                        : "Your previous recovery codes will stop working when you generate a new set."}
                  </p>
                  <label className="block text-sm font-medium">
                    Current password
                    <Input
                      required
                      type="password"
                      autoComplete="current-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="mt-2"
                    />
                  </label>
                </>
              )}
              {step !== "enroll" && (
                <>
                  <CodeField
                    code={code}
                    setCode={setCode}
                    recovery={recovery}
                  />
                  {step !== "confirm" && (
                    <button
                      type="button"
                      className="text-sm text-primary"
                      onClick={() => {
                        setRecovery(!recovery);
                        setCode("");
                      }}
                    >
                      {recovery
                        ? "Use authenticator code"
                        : "Use a recovery code"}
                    </button>
                  )}
                </>
              )}
              <div className="flex flex-wrap gap-2">
                <Button disabled={busy} type="submit">
                  {busy === "checking" ? "Checking status…" : busy ? ({
                    enroll: "Preparing…", confirm: "Enabling…", recovery: "Replacing…", disable: "Turning off…"
                  }[step]) : step === "enroll"
                    ? "Continue"
                    : step === "confirm"
                      ? "Verify and enable"
                      : step === "recovery"
                        ? "Generate new codes"
                        : "Turn off"}
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => { if (operation.current) operation.current.abort(); else reset(); }}
                >
                  Cancel
                </Button>
              </div>
            </form>
          )}
          {error && (
            <p role="alert" className="mt-2 text-sm text-destructive">
              {error}
            </p>
          )}
        </Dialog>
      )}
    </div>
  );
}
