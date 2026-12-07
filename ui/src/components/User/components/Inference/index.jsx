import { useEffect, useState } from "react";
import {
  IconArrowLeft,
  IconCopy,
  IconPlus,
  IconRefresh,
} from "@tabler/icons-react";
import { Button } from "@/components/ui/button";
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

async function request(path, method = "GET", payload) {
  const response = await fetch(path, {
    method,
    headers: { "Content-Type": "application/json" },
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
        <h3>Providers</h3>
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
            {p.upstream_style && (
              <small>
                Deep’s existing router also applies its own Ultracave
                instructions.
              </small>
            )}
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
        <h3>Model aliases</h3>
        {draft.routes.map((r, i) => (
          <div className={css.section} key={i}>
            <div className={css.grid}>
              {[
                ["alias", "Client model alias"],
                ["model", "Upstream model ID"],
              ].map(([k, l]) => (
                <Field key={k} label={l}>
                  <input
                    value={r[k]}
                    onChange={(e) => edit("routes", i, { [k]: e.target.value })}
                  />
                </Field>
              ))}
              <Field label="Provider">
                <select
                  value={r.provider}
                  onChange={(e) =>
                    edit("routes", i, { provider: e.target.value })
                  }
                >
                  {draft.providers.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name || "Unnamed provider"}
                    </option>
                  ))}
                </select>
              </Field>
              {[
                ["context", "Context tokens"],
                ["slots", "Concurrent slots"],
                ["input_price", "Input USD per 1M"],
                ["output_price", "Output USD per 1M"],
              ].map(([k, l]) => (
                <Field key={k} label={l}>
                  <input
                    type="number"
                    min={k.includes("price") ? 0 : 1}
                    step={k.includes("price") ? "any" : "1"}
                    value={r[k] ?? ""}
                    onChange={(e) =>
                      edit("routes", i, {
                        [k]:
                          e.target.value === "" ? null : Number(e.target.value),
                      })
                    }
                  />
                </Field>
              ))}
            </div>
            <div className={css.row}>
              {[
                ["images", "Images"],
                ["tools", "Tools"],
                ["schema", "JSON schema"],
                ["local_only", "Local only"],
              ].map(([k, l]) => (
                <Toggle
                  key={k}
                  label={l}
                  value={r[k]}
                  change={(v) => edit("routes", i, { [k]: v })}
                />
              ))}
            </div>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => remove("routes", i)}
            >
              Remove binding
            </Button>
          </div>
        ))}
        <Button
          variant="outline"
          disabled={!draft.providers.length}
          onClick={() =>
            add("routes", {
              provider: draft.providers[0].id,
              alias: "",
              model: "",
              context: 131072,
              slots: 4,
            })
          }
        >
          Add model binding
        </Button>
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
          <h4>Copy your new key now</h4>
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
  const [items, setItems] = useState([]),
    [active, setActive] = useState(""),
    [tab, setTab] = useState(tabs[0]),
    [draft, setDraft] = useState(null),
    [privateBase, setBase] = useState(""),
    [privateUrls, setUrls] = useState([]),
    [styles, setStyles] = useState({}),
    [notice, setNotice] = useState(""),
    [secret, setSecret] = useState(""),
    [health, setHealth] = useState(null),
    [busy, setBusy] = useState(false),
    [loaded, setLoaded] = useState(false);
  const gateway = items.find((g) => g.id === active);
  async function load() {
    const data = await request(api);
    setItems(data.gateways);
    setBase(data.private_base);
    setUrls(data.private_providers);
    setStyles(data.styles || {});
    setLoaded(true);
    return data.gateways;
  }
  useEffect(() => {
    load().catch((e) => setNotice(msg(e)));
  }, []);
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
  const base =
    gateway &&
    (gateway.public
      ? window.location.origin + "/api/inference/g"
      : privateBase + "/g") +
      "/" +
      gateway.id +
      "/v1";
  return (
    <div className={css.page}>
      <div className={css.wrap}>
        <div className={css.header}>
          <div>
            {(active || draft) && (
              <Button variant="ghost" size="sm" onClick={back}>
                <IconArrowLeft size={16} /> AI Gateways
              </Button>
            )}
            <h1>
              {gateway?.name || (draft ? "Create gateway" : "AI Gateways")}
            </h1>
          </div>
          {!active && !draft && (
            <Button
              onClick={() => {
                setDraft(empty());
                setNotice("");
              }}
            >
              <IconPlus size={16} /> Create gateway
            </Button>
          )}
        </div>
        {notice && (
          <p role="status" className={css.notice}>
            {notice}
          </p>
        )}
        {!active && !draft && (
          <section>
            {!loaded ? (
              <p role="status">Loading gateways…</p>
            ) : !items.length ? (
              <p>
                Create a gateway to connect a model provider and issue a client
                key.
              </p>
            ) : (
              items.map((g) => (
                <button
                  className={css.gateway}
                  key={g.id}
                  onClick={() => open(g)}
                >
                  <strong>{g.name}</strong>
                  <small>
                    {g.public ? "Public + private" : "Private network"} ·{" "}
                    {new Set(g.routes.map((r) => r.alias)).size} models ·{" "}
                    {g.keys.filter((k) => !k.revoked).length} keys ·{" "}
                    {g.requests_24h} requests in 24h
                  </small>
                </button>
              ))
            )}
          </section>
        )}
        {gateway && (
          <nav aria-label="Gateway settings" className={css.tabs}>
            {tabs.map((t) => (
              <button
                key={t}
                aria-current={t === tab ? "page" : undefined}
                onClick={() => {
                  setTab(t);
                  setSecret("");
                  if (t === "Models & routing" && !draft)
                    setDraft(structuredClone(gateway));
                }}
              >
                {t}
              </button>
            ))}
          </nav>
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
              <h3>Models</h3>
              <p>
                {[...new Set(gateway.routes.map((r) => r.alias))].join(", ") ||
                  "No models configured"}
              </p>
              <h3>OpenCode</h3>
              <small>
                Use a client key from the API keys tab for OPENCODE_GATEWAY_KEY.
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
                          [...new Set(gateway.routes.map((r) => r.alias))].map(
                            (a) => {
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
                            },
                          ),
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
    </div>
  );
}
