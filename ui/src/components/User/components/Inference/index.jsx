import { useCallback, useEffect, useRef, useState } from "react";
import { IconCopy, IconPlus, IconRefresh } from "@tabler/icons-react";
import { Button } from "@/components/ui/button";
import { PageHeader } from "@/components/ui/workspace";
import SecretAccess, { secretHeaders } from "@/components/ui/secret-access";
import { Dialog } from "@/components/ui/dialog";
import { StatusTabs } from "@/components/ui/status-tabs";
import GatewayInventory from "./GatewayInventory";
import { useWorkspaceState } from "@/shared/contexts/workspaceCache";
import css from "./inference.module.css";

const api = "/api/inference/admin/gateways";
const tabs = ["Overview", "Models & routing", "API keys", "Usage"];
const empty = () => ({
  name: "",
  public: false,
  ultracave: false,
  style: "standard",
  providers: [],
  routes: [],
  skills: [],
});
const msg = (e) => e.message || "Request failed";

async function request(path, method = "GET", payload, headers = {}) {
  const response = await fetch(path, {
    method,
    headers: { "Content-Type": "application/json", ...headers },
    cache: "no-store",
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  const body = await response.json();
  if (!response.ok)
    throw new Error(
      body.error?.message || body.detail || "Gateway request failed",
    );
  return body;
}
function Field({ label, children }) {
  return (
    <label className={css.field}>
      <span>{label}</span>
      {children}
    </label>
  );
}
function Toggle({ label, value, change }) {
  return (
    <label className={css.toggle}>
      <input
        type="checkbox"
        checked={!!value}
        onChange={(e) => change(e.target.checked)}
      />
      {label}
    </label>
  );
}
function Copy({ value, notice }) {
  return (
    <Button
      variant="ghost"
      size="sm"
      title="Copy"
      aria-label="Copy to clipboard"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          notice("Copied");
        } catch {
          notice("Select the text to copy it");
        }
      }}
    >
      <IconCopy size={17} />
    </Button>
  );
}
function RevealKey({ gatewayId, kind, id, label, notice, copy = false }) {
  const [verifying, setVerifying] = useState(false);
  const [key, setKey] = useState("");
  const [loading, setLoading] = useState(false);
  async function accessClientKey() {
    if (loading) return;
    setLoading(true);
    try {
      const result = request(`${api}/${gatewayId}/keys/${id}/copy`, "POST").then(data => data.key);
      if (copy) {
        try {
          // Start the clipboard operation during the click gesture on Safari.
          if (window.ClipboardItem && navigator.clipboard?.write) {
            await navigator.clipboard.write([new ClipboardItem({
              "text/plain": result.then(value => new Blob([value], {type: "text/plain"})),
            })]);
          } else {
            await navigator.clipboard.writeText(await result);
          }
          notice("API key copied");
          return;
        } catch {
          const value = await result;
          setKey(value);
          notice("Clipboard unavailable. Select the key to copy it.");
        }
      } else {
        setKey(await result);
      }
    } catch (error) {
      notice(msg(error));
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => {
    if (!key) return;
    const timer = setTimeout(() => setKey(""), 60000);
    return () => clearTimeout(timer);
  }, [key]);
  if (key)
    return (
      <div className={css.copy}>
        <code>{key}</code>
        <Copy value={key} notice={notice} />
        <Button variant="ghost" size="sm" onClick={() => setKey("")}>
          Hide
        </Button>
      </div>
    );
  if (verifying)
    return (
      <SecretAccess
        scope={`inference-gateway:${gatewayId}`}
        onCancel={() => setVerifying(false)}
        onVerified={async (grant) => {
          try {
            const result = await request(
              `/api/inference/reveal/${gatewayId}/${kind}/${id}`,
              "POST",
              undefined,
              secretHeaders(grant),
            );
            setKey(result.key);
          } catch (e) {
            notice(msg(e));
          } finally {
            setVerifying(false);
          }
        }}
      />
    );
  return (
    <Button variant="outline" size="sm" disabled={loading} onClick={kind === "keys" ? accessClientKey : () => setVerifying(true)}>
      {copy && <IconCopy size={15} />}
      {label}
    </Button>
  );
}

function OverviewKey({ gateway, notice, manageKeys }) {
  const [selected, setSelected] = useState("");
  const keys = gateway.keys.filter(k => k.revealable && !k.revoked && (!k.expires || k.expires > Date.now() / 1000));
  const current = keys.find(k => k.id === selected) || keys[0];
  if (!current) return <div><Button size="sm" variant="outline" onClick={manageKeys}>Manage API keys</Button></div>;
  return <div className={css.row}>
    {keys.length > 1
      ? <select className="max-w-full rounded-md bg-control px-2 py-1.5 text-sm" aria-label="Client API key"
          value={current.id} onChange={event => setSelected(event.target.value)}>
          {keys.map(k => <option key={k.id} value={k.id}>{k.name} · {k.prefix}…</option>)}
        </select>
      : <small>{current.name} · {current.prefix}…</small>}
    <RevealKey key={current.id} gatewayId={gateway.id} kind="keys" id={current.id}
      label="Copy API key" copy notice={notice} />
  </div>;
}

function AliasRoutes({ routes, providers }) {
  const aliases = [...new Set(routes.map(r => r.alias).filter(Boolean))];
  if (!aliases.length) return <small>No model aliases configured.</small>;
  return (
    <dl className={css.aliases}>
      {aliases.map(alias => (
        <div key={alias}>
          <dt><code>{alias}</code></dt>
          <dd>{routes.filter(r => r.alias === alias).map(r => {
            const provider = providers.find(p => p.id === r.provider);
            return <span key={JSON.stringify([r.provider, r.model, routes.indexOf(r)])}>
              {provider?.name || "Unnamed provider"} · {r.model || "Choose a model"}
            </span>;
          })}</dd>
        </div>
      ))}
    </dl>
  );
}

function ModelBinding({ route, edit, remove }) {
  const update = (field, value) => edit({ [field]: value });
  return (
    <div className={css.binding}>
      <div className={css.grid}>
        <Field label="Upstream model ID">
          <input value={route.model} onChange={e => update("model", e.target.value)} />
        </Field>
        <Field label="Client model alias">
          <input list="gateway-aliases" value={route.alias} onChange={e => update("alias", e.target.value)} />
        </Field>
      </div>
      <details className={css.advanced}>
        <summary>Capabilities and scheduling</summary>
        <div className={css.grid}>
          {[
            ["context", "Context tokens"], ["slots", "Concurrent slots"],
            ["input_price", "Input USD per 1M tokens"], ["output_price", "Output USD per 1M tokens"],
          ].map(([k, label]) => (
            <Field key={k} label={label}>
              <input type="number" min={k.includes("price") ? 0 : 1} step={k.includes("price") ? "any" : 1}
                value={route[k] ?? ""} onChange={e => update(k, e.target.value === "" ? null : Number(e.target.value))} />
            </Field>
          ))}
        </div>
        <div className={css.row}>
          {[["images","Images"],["tools","Tools"],["schema","JSON schema"],["local_only","Local only"]].map(([k,label]) => (
            <Toggle key={k} label={label} value={route[k]} change={value => update(k, value)} />
          ))}
        </div>
        <Toggle label="Use measured private worker speeds" value={route.performance}
          change={enabled => update("performance", enabled ? {prefill_tps:3000, decode_tps:90, startup_seconds:0.4} : null)} />
        {route.performance && <div className={css.grid}>
          {[["prefill_tps","Prompt tokens/s"],["decode_tps","Output tokens/s alone"],
            ["batched_decode_tps","Output tokens/s per shared slot"],["startup_seconds","Startup seconds"]].map(([k,label]) => (
            <Field key={k} label={label}>
              <input type="number" min={k === "startup_seconds" ? 0 : 0.01} step="any"
                placeholder={k === "batched_decode_tps" ? String(route.performance.decode_tps ?? 90) : undefined}
                value={route.performance[k] ?? ""}
                onChange={e => {
                  const performance = {...route.performance};
                  if (e.target.value === "") delete performance[k];
                  else performance[k] = Number(e.target.value);
                  update("performance", performance);
                }} />
            </Field>
          ))}
        </div>}
      </details>
      <Button size="sm" variant="ghost" onClick={remove}>Remove binding</Button>
    </div>
  );
}

function Editor({ draft, setDraft, privateUrls, notify, styles, library }) {
  const update = (k, v) => setDraft({ ...draft, [k]: v });
  const edit = (k, i, v) =>
    update(
      k,
      draft[k].map((row, n) => (n === i ? { ...row, ...v } : row)),
    );
  const remove = (k, i) =>
    update(
      k,
      draft[k].filter((_, n) => n !== i),
    );
  const add = (k, v) => update(k, [...draft[k], v]);
  return (
    <>
      <div className={css.section}>
        <Field label="Gateway name">
          <input
            value={draft.name}
            onChange={(e) => update("name", e.target.value)}
          />
        </Field>
        <Toggle
          label="Allow access through the public PortHub URL"
          value={draft.public}
          change={(v) => update("public", v)}
        />
      </div>
      <section>
        <h3>Providers and models</h3>
        <small>Choose the model each provider runs. Use the same client alias on multiple providers to balance requests between them.</small>
        <datalist id="gateway-aliases">
          {[...new Set(draft.routes.map(r => r.alias).filter(Boolean))].map(alias => <option key={alias} value={alias} />)}
        </datalist>
        <datalist id="inference-endpoints">
          {[
            ...new Set([
              ...privateUrls,
              "https://api.openai.com/v1",
              "https://openrouter.ai/api/v1",
            ]),
          ].map((u) => (
            <option key={u} value={u} />
          ))}
        </datalist>
        {draft.providers.map((p, i) => (
          <div className={css.section} key={p.id}>
            <h4>{p.name || "New provider"}</h4>
            <div className={css.grid}>
              <Field label="Provider name">
                <input
                  value={p.name}
                  onChange={(e) =>
                    edit("providers", i, { name: e.target.value })
                  }
                />
              </Field>
              <Field label="Base URL">
                <input
                  list="inference-endpoints"
                  value={p.url}
                  onChange={(e) =>
                    edit("providers", i, { url: e.target.value })
                  }
                />
              </Field>
              <Field label="Provider API key">
                <input
                  type="password"
                  autoComplete="new-password"
                  placeholder={
                    p.authenticated
                      ? "Credential configured"
                      : "Optional for local workers"
                  }
                  value={p.credential || ""}
                  onChange={(e) =>
                    edit("providers", i, { credential: e.target.value })
                  }
                />
              </Field>
            </div>
            {p.revealable ? (
              <RevealKey
                gatewayId={draft.id}
                kind="providers"
                id={p.id}
                label="Reveal saved provider key"
                notice={notify}
              />
            ) : (
              p.authenticated && (
                <small>The executor supplies this credential.</small>
              )
            )}
            {p.upstream_style && (
              <small>
                Deep’s existing router also applies its own Ultracave
                instructions.
              </small>
            )}
            {draft.routes.map((route, index) => route.provider === p.id && (
              <ModelBinding key={index} route={route} edit={patch => edit("routes", index, patch)} remove={() => remove("routes", index)} />
            ))}
            <div className={css.row}>
            <Button size="sm" variant="outline" onClick={() => add("routes", {
              provider:p.id, alias:"", model:"", context:131072, slots:4,
            })}><IconPlus size={15} /> Add model binding</Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={() =>
                setDraft({
                  ...draft,
                  providers: draft.providers.filter((x) => x.id !== p.id),
                  routes: draft.routes.filter((x) => x.provider !== p.id),
                })
              }
            >
              Remove provider
            </Button>
            </div>
          </div>
        ))}
        <Button
          variant="outline"
          onClick={() =>
            add("providers", { id: crypto.randomUUID(), name: "", url: "" })
          }
        >
          Add provider
        </Button>
      </section>
      <section>
        <h3>Routing preview</h3>
        <AliasRoutes routes={draft.routes} providers={draft.providers} />
      </section>
      <section>
        <h3>System instructions</h3>
        <div className={css.row}>
          <Toggle
            label="Ultracave"
            value={draft.ultracave}
            change={(v) => update("ultracave", v)}
          />
          <Field label="Intensity">
            <select
              disabled={!draft.ultracave}
              value={draft.style}
              onChange={(e) => update("style", e.target.value)}
            >
              {["light", "standard", "ultra"].map((v) => (
                <option key={v}>{v}</option>
              ))}
            </select>
          </Field>
        </div>
        {draft.skills.map((s, i) => (
          <div className={css.section} key={i}>
            <Field label="Skill name">
              <input
                value={s.name}
                onChange={(e) => edit("skills", i, { name: e.target.value })}
              />
            </Field>
            <Field label="Instructions">
              <textarea
                rows="4"
                value={s.text}
                onChange={(e) => edit("skills", i, { text: e.target.value })}
              />
            </Field>
            <div className={css.row}>
              <Toggle
                label="Enabled"
                value={s.enabled}
                change={(v) => edit("skills", i, { enabled: v })}
              />
              <Button
                variant="ghost"
                size="sm"
                disabled={i === 0}
                onClick={() => {
                  const list = [...draft.skills];
                  [list[i - 1], list[i]] = [list[i], list[i - 1]];
                  update("skills", list);
                }}
              >
                Move up
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => remove("skills", i)}
              >
                Remove skill
              </Button>
            </div>
          </div>
        ))}
        {library.length > 0 && (
          <Field label="Reuse a saved skill">
            <select
              value=""
              onChange={(e) => {
                if (e.target.value !== "")
                  add("skills", {
                    ...library[Number(e.target.value)],
                    enabled: true,
                  });
              }}
            >
              <option value="">Choose a skill</option>
              {library.map((s, i) => (
                <option value={i} key={i}>
                  {s.name}
                </option>
              ))}
            </select>
          </Field>
        )}
        <div className={css.row}>
          <Button
            variant="outline"
            onClick={() => add("skills", { name: "", text: "", enabled: true })}
          >
            Add skill
          </Button>
          <label className={css.upload}>
            Import Markdown
            <input
              type="file"
              accept=".md,.markdown,text/markdown,text/plain"
              onChange={async (e) => {
                const file = e.target.files[0];
                e.target.value = "";
                if (!file) return;
                if (file.size > 131072) {
                  notify("Choose a smaller Markdown file");
                  return;
                }
                try {
                  const text = await file.text();
                  setDraft((prev) => ({
                    ...prev,
                    skills: [
                      ...prev.skills,
                      {
                        name: file.name.replace(/\.md$/i, ""),
                        text,
                        enabled: true,
                      },
                    ],
                  }));
                } catch {
                  notify("Could not read the file");
                }
              }}
            />
          </label>
        </div>
        <details>
          <summary>Preview effective instructions</summary>
          <pre className={css.prompt}>
            {[
              draft.ultracave ? styles[draft.style] : "",
              ...draft.skills.filter((s) => s.enabled).map((s) => s.text),
            ]
              .filter(Boolean)
              .join("\n\n") || "No PortHub instructions enabled"}
          </pre>
          <small>
            Approximate added tokens:{" "}
            {Math.ceil(
              new TextEncoder().encode(
                [
                  draft.ultracave ? styles[draft.style] : "",
                  ...draft.skills.filter((s) => s.enabled).map((s) => s.text),
                ]
                  .filter(Boolean)
                  .join("\n\n"),
              ).length / 4,
            )}
            . Actual tokenization depends on the model.
          </small>
        </details>
      </section>
    </>
  );
}
function Keys({ gateway, run, secret, setSecret, notice }) {
  const available = [...new Set(gateway.routes.map((r) => r.alias))];
  const [name, setName] = useState(""),
    [aliases, setAliases] = useState([]),
    [local, setLocal] = useState(false),
    [rpm, setRpm] = useState(60),
    [limit, setLimit] = useState(4),
    [expiry, setExpiry] = useState("");
  return (
    <>
      <div className={css.section}>
        <h3>Issue a client key</h3>
        <div className={css.grid}>
          <Field label="Key name">
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="opencode-luna"
            />
          </Field>
          <Field label="Requests per minute">
            <input
              type="number"
              min="1"
              value={rpm}
              onChange={(e) => setRpm(Number(e.target.value))}
            />
          </Field>
          <Field label="Concurrent requests">
            <input
              type="number"
              min="1"
              value={limit}
              onChange={(e) => setLimit(Number(e.target.value))}
            />
          </Field>
          <Field label="Expiry (optional)">
            <input
              type="datetime-local"
              value={expiry}
              onChange={(e) => setExpiry(e.target.value)}
            />
          </Field>
        </div>
        <h4>Allowed aliases</h4>
        <div className={css.row}>
          {available.map((a) => (
            <Toggle
              key={a}
              label={a}
              value={aliases.includes(a)}
              change={(on) =>
                setAliases(
                  on ? [...aliases, a] : aliases.filter((x) => x !== a),
                )
              }
            />
          ))}
        </div>
        {!available.length && (
          <small>Add a model binding to issue a key.</small>
        )}
        <Toggle
          label="Private providers only"
          value={local}
          change={setLocal}
        />
        <Button
          disabled={!name.trim() || !aliases.length}
          onClick={() =>
            run(async () => {
              const v = await request(
                api + "/" + gateway.id + "/keys",
                "POST",
                {
                  name,
                  aliases,
                  local_only: local,
                  rpm,
                  concurrency: limit,
                  expires: expiry
                    ? Math.floor(Date.parse(expiry) / 1000)
                    : null,
                },
              );
              setSecret(v.key);
              setName("");
            })
          }
        >
          Create key
        </Button>
      </div>
      {secret && (
        <div className={css.section}>
          <h4>New client key</h4>
          <div className={css.copy}>
            <code>{secret}</code>
            <Copy value={secret} notice={notice} />
            <Button variant="ghost" onClick={() => setSecret("")}>
              Dismiss
            </Button>
          </div>
        </div>
      )}
      {gateway.keys.map((k) => (
        <div key={k.id} className={css.item}>
          <div>
            <strong>{k.name}</strong>
            <small>
              {k.prefix}… · {k.aliases.join(", ")} ·{" "}
              {k.revoked
                ? "Revoked"
                : k.expires && k.expires < Date.now() / 1000
                  ? "Expired"
                  : "Active"}
            </small>
          </div>
          {!k.revoked &&
            (!k.expires || k.expires > Date.now() / 1000) &&
            (k.revealable ? (
              <RevealKey
                gatewayId={gateway.id}
                kind="keys"
                id={k.id}
                label="Reveal client key"
                notice={notice}
              />
            ) : (
              <small>
                This key was saved as a hash. Rotate it to get a revealable key.
              </small>
            ))}
          {!k.revoked && (
            <div className={css.row}>
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  if (
                    window.confirm(
                      "Rotate this key and invalidate the previous one?",
                    )
                  )
                    run(async () =>
                      setSecret(
                        (
                          await request(
                            api + "/" + gateway.id + "/keys/" + k.id,
                            "POST",
                          )
                        ).key,
                      ),
                    );
                }}
              >
                Rotate
              </Button>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  if (window.confirm("Revoke this key?"))
                    run(() =>
                      request(
                        api + "/" + gateway.id + "/keys/" + k.id,
                        "DELETE",
                      ),
                    );
                }}
              >
                Revoke
              </Button>
            </div>
          )}
        </div>
      ))}
    </>
  );
}
function Usage({ gateway }) {
  const [filters, setFilters] = useState({
      hours: "24",
      alias: "",
      provider: "",
      key_id: "",
    }),
    [report, setReport] = useState(null),
    [error, setError] = useState("");
  useEffect(() => {
    let live = true;
    async function load() {
      try {
        const value = await request(
          api + "/" + gateway.id + "/usage?" + new URLSearchParams(filters),
        );
        if (live) {
          setReport(value);
          setError("");
        }
      } catch (e) {
        if (live) setError(msg(e));
      }
    }
    load();
    const timer = setInterval(load, 15000);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [gateway.id, filters]);
  const choices = {
    hours: [
      ["1", "Last hour"],
      ["24", "Last 24 hours"],
      ["168", "Last 7 days"],
      ["720", "Last 30 days"],
    ],
    alias: [...new Set(gateway.routes.map((r) => r.alias))].map((a) => [a, a]),
    provider: gateway.providers.map((p) => [p.id, p.name]),
    key_id: gateway.keys.map((k) => [k.id, k.name]),
  };
  return (
    <>
      <div className={css.grid}>
        {Object.entries(choices).map(([k, opts]) => (
          <Field
            key={k}
            label={
              {
                hours: "Time range",
                alias: "Model",
                provider: "Provider",
                key_id: "Client key",
              }[k]
            }
          >
            <select
              value={filters[k]}
              onChange={(e) => setFilters({ ...filters, [k]: e.target.value })}
            >
              {k !== "hours" && <option value="">All</option>}
              {opts.map(([v, l]) => (
                <option key={v} value={v}>
                  {l}
                </option>
              ))}
            </select>
          </Field>
        ))}
      </div>
      {error && <p role="alert">{error}</p>}
      {report && (
        <>
          <div className={css.metrics}>
            {Object.entries({
              Requests: report.totals.requests,
              Errors: report.totals.errors,
              "Active now": report.active,
              "Input tokens": report.totals.input,
              "Output tokens": report.totals.output,
              "Cached tokens": report.totals.cached,
              "Mean first token":
                report.totals.ttft != null
                  ? Math.round(report.totals.ttft) + " ms"
                  : null,
              "Estimated cost":
                report.totals.cost != null
                  ? "$" + report.totals.cost.toFixed(4)
                  : null,
            }).map(([k, v]) => (
              <div key={k}>
                <small>{k}</small>
                <b>{v ?? "—"}</b>
              </div>
            ))}
          </div>
          <h3>Recent requests</h3>
          {report.requests.length === 0 && (
            <small>No requests in this period.</small>
          )}
          {report.requests.map((r) => (
            <details className={css.section} key={r.id}>
              <summary>
                {new Date(r.stamp * 1000).toLocaleTimeString()} · {r.alias} ·{" "}
                {r.status} · {r.ms} ms
              </summary>
              <small>
                {gateway.keys.find((k) => k.id === r.key_id)?.name} ·{" "}
                {gateway.providers.find((p) => p.id === r.provider)?.name ||
                  "No provider"}{" "}
                · {r.reason}
              </small>
              <small>
                Ultracave {r.style} ·{" "}
                {JSON.parse(r.skills).join(", ") || "No custom skills"} ·{" "}
                {r.injected_bytes} instruction bytes
              </small>
            </details>
          ))}
        </>
      )}
    </>
  );
}

export default function Inference() {
  const [catalog, setCatalog] = useWorkspaceState("inference.catalog", null);
  const [traffic, setTraffic] = useWorkspaceState("inference.traffic", null);
  const items = catalog?.gateways || [];
  const privateBase = catalog?.private_base || "";
  const privateUrls = catalog?.private_providers || [];
  const styles = catalog?.styles || {};
  const sequence = useRef(0);
  const [active, setActive] = useState(""),
    [tab, setTab] = useState(tabs[0]),
    [draft, setDraft] = useState(null),
    [notice, setNotice] = useState(""),
    [secret, setSecret] = useState(""),
    [health, setHealth] = useState(null),
    [busy, setBusy] = useState(false);
  const gateway = items.find((g) => g.id === active);
  const load = useCallback(async () => {
    const id = ++sequence.current;
    const data = await request(api);
    if (id === sequence.current) setCatalog(data);
  }, [setCatalog]);
  useEffect(() => {
    let mounted = true;
    load().catch((e) => {
      if (mounted) setNotice(msg(e));
    });
    return () => {
      mounted = false;
      sequence.current++;
    };
  }, [load]);

  const showList = !active && !draft;
  useEffect(() => {
    if (!showList || !items.length) return;
    let stopped = false;
    let timer;
    async function poll() {
      if (document.visibilityState === "visible") {
        try {
          const snapshot = await request("/api/inference/admin/traffic");
          if (!stopped) setTraffic(snapshot);
        } catch {
          if (!stopped) setTraffic({ gateways: {} });
        }
      }
      if (!stopped) timer = setTimeout(poll, 2000);
    }
    poll();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [showList, items.length, setTraffic]);
  async function run(fn) {
    if (busy) return;
    setBusy(true);
    setNotice("");
    try {
      await fn();
      await load();
    } catch (e) {
      setNotice(msg(e));
    } finally {
      setBusy(false);
    }
  }
  function open(g) {
    setActive(g.id);
    setTab(tabs[0]);
    setSecret("");
    setHealth(null);
    setDraft(null);
    setNotice("");
  }
  async function probe() {
    setHealth(null);
    await run(async () =>
      setHealth(await request(api + "/" + active + "/health")),
    );
  }
  function back() {
    setActive("");
    setDraft(null);
    setSecret("");
    setNotice("");
  }
  const base = gateway && (gateway.public
    ? (catalog?.public_origin || window.location.origin) + "/api/inference/" + (gateway.slug || "g/" + gateway.id)
    : privateBase + "/g/" + gateway.id) + "/v1";
  return (
    <div className="workspace-page">
      <PageHeader title="AI Gateways" />
      <div className="machine-list-pane flex min-h-0 flex-1 flex-col">
        {showList && notice && <p role="status" className={css.notice}>{notice}</p>}
        {catalog ? <GatewayInventory items={items} groups={catalog.groups || []} snapshot={traffic} open={open}
          create={() => { setDraft(empty()); setNotice(""); }}
          mutate={async (suffix,method,data) => {
            const result = await request("/api/inference/admin/groups" + suffix,method,data);
            await load();
            return result;
          }} /> : notice ? <Button variant="secondary" onClick={() => {
            setNotice(""); load().catch(e => setNotice(msg(e)));
          }}>Retry</Button> : <p role="status">Loading gateways…</p>}
      </div>
      <Dialog
        opened={!showList}
        onClose={() => {
          if (busy) return;
          if (
            draft &&
            JSON.stringify(draft) !== JSON.stringify(gateway || empty()) &&
            !window.confirm("Discard unsaved gateway changes?")
          )
            return;
          back();
        }}
        title={gateway?.name || "Create gateway"}
        size="xl"
        closeButtonProps={{ "aria-label": "Close gateway" }}
      >
        <div className={css.page}>
          {notice && (
            <p role="status" className={css.notice}>
              {notice}
            </p>
          )}
          {gateway && (
            <div className="mb-4 overflow-x-auto pb-1">
              <StatusTabs
                label="Gateway settings"
                value={tab}
                options={tabs.map((label) => ({ label, value: label }))}
                onChange={(t) => {
                  setTab(t);
                  setSecret("");
                  if (t === "Models & routing" && !draft)
                    setDraft(structuredClone(gateway));
                }}
              />
            </div>
          )}
          <fieldset disabled={busy} className={css.body}>
            {gateway && tab === "Overview" && (
              <>
                <Field label="OpenAI-compatible base URL">
                  <div className={css.copy}>
                    <code>{base}</code>
                    <Copy value={base} notice={setNotice} />
                  </div>
                </Field>
                <OverviewKey key={gateway.id} gateway={gateway} notice={setNotice} manageKeys={() => setTab("API keys")} />
                <h3>Model routes</h3>
                <AliasRoutes routes={gateway.routes} providers={gateway.providers} />
                <h3>OpenCode</h3>
                <small>
                  Use a client key from the API keys tab for
                  OPENCODE_GATEWAY_KEY.
                </small>
                <pre>
                  {JSON.stringify(
                    {
                      providers: {
                        porthub: {
                          package: "@opencode/ai/providers/openai-compatible",
                          settings: {
                            baseURL: base,
                            apiKey: "{env:OPENCODE_GATEWAY_KEY}",
                          },
                          models: Object.fromEntries(
                            [
                              ...new Set(gateway.routes.map((r) => r.alias)),
                            ].map((a) => {
                              const targets = gateway.routes.filter(
                                (r) => r.alias === a,
                              );
                              return [
                                a,
                                {
                                  name: a,
                                  modelID: a,
                                  capabilities: {
                                    input: targets.some((r) => r.images)
                                      ? ["text", "image"]
                                      : ["text"],
                                    output: ["text"],
                                    tools: targets.some((r) => r.tools),
                                  },
                                  limit: {
                                    context: Math.max(
                                      ...targets.map((r) => r.context),
                                    ),
                                  },
                                },
                              ];
                            }),
                          ),
                        },
                      },
                    },
                    null,
                    2,
                  )}
                </pre>
                <div className={css.row}>
                  <h3>Provider health</h3>
                  <Button size="sm" variant="outline" onClick={probe}>
                    <IconRefresh size={16} /> Check providers
                  </Button>
                </div>
                {health?.map((p) => (
                  <div className={css.item} key={p.id}>
                    <b>{p.name}</b>
                    <span>
                      {p.status === 200
                        ? "Reachable"
                        : p.status === 401
                          ? "Credential rejected"
                          : "Unavailable (" + p.status + ")"}
                    </span>
                  </div>
                ))}
              </>
            )}
            {draft && (!gateway || tab === "Models & routing") && (
              <>
                <Editor
                  draft={draft}
                  setDraft={setDraft}
                  privateUrls={privateUrls}
                  notify={setNotice}
                  styles={styles}
                  library={items
                    .flatMap((g) => g.skills)
                    .filter(
                      (s, i, all) =>
                        all.findIndex(
                          (other) =>
                            other.name === s.name && other.text === s.text,
                        ) === i,
                    )}
                />
                <div className={css.row}>
                  <Button
                    onClick={() =>
                      run(async () => {
                        const next = await request(
                          api + (gateway ? "/" + gateway.id : ""),
                          gateway ? "PUT" : "POST",
                          draft,
                        );
                        open(next);
                        setNotice("Gateway saved");
                      })
                    }
                  >
                    {gateway ? "Publish changes" : "Create gateway"}
                  </Button>
                  {gateway && (
                    <Button
                      variant="ghost"
                      onClick={() => {
                        if (
                          window.confirm(
                            "Delete this gateway and revoke all its keys?",
                          )
                        )
                          run(async () => {
                            await request(api + "/" + active, "DELETE");
                            back();
                          });
                      }}
                    >
                      Delete gateway
                    </Button>
                  )}
                </div>
              </>
            )}
            {gateway && tab === "API keys" && (
              <Keys
                gateway={gateway}
                run={run}
                secret={secret}
                setSecret={setSecret}
                notice={setNotice}
              />
            )}
            {gateway && tab === "Usage" && <Usage gateway={gateway} />}
          </fieldset>
        </div>
      </Dialog>
    </div>
  );
}
