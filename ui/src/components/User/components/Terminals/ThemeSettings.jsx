import { useState } from "react";
import axios from "axios";
import { IconSearch, IconCheck } from "@tabler/icons-react";
import { useDispatch } from "react-redux";
import { authActions } from "@/redux/features/authSlice";
import apiRoutes from "@/shared/routes/apiRoutes";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { themes, terminalTheme } from "./themes.mjs";

export default function ThemeSettings({
  preferences,
  onClose,
  hostTheme,
  onHostSave,
  onSaving,
}) {
  const [choice, setChoice] = useState(
    onHostSave ? (hostTheme ?? null) : preferences?.terminal_theme || "default",
  );
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const matching = Object.entries(themes).filter(([id, theme]) => {
    const search = query.trim().toLowerCase();
    return theme.name.toLowerCase().includes(search) || id.includes(search);
  });
  const dispatch = useDispatch();
  const inherited = terminalTheme(preferences?.terminal_theme);
  const { name, colors } = choice === null ? inherited : terminalTheme(choice);
  async function save() {
    if (saving) return;
    setSaving(true);
    onSaving?.(true);
    try {
      if (onHostSave) {
        await onHostSave(choice);
        onClose();
        return;
      }
      const { data } = await axios.patch(apiRoutes.userPreferences, {
        terminal_theme: choice,
      });
      dispatch(
        authActions.updateAccountInfo({
          preferences: { ...preferences, ...data, terminal_theme: choice },
        }),
      );
      onClose();
    } catch {
      setError("Could not save your terminal theme.");
    } finally {
      setSaving(false);
      onSaving?.(false);
    }
  }
  const content = (
    <div
      onKeyDown={(e) => {
        if (onHostSave && e.key === "Escape") {
          e.stopPropagation();
          e.preventDefault();
          if (!saving) onClose();
        }
      }}
    >
      <fieldset disabled={saving} className="space-y-2">
        <legend className="mb-2 w-full text-sm font-medium">
          Color theme{" "}
          <span className="float-right text-xs font-normal text-muted-foreground">
            {name}
          </span>
        </legend>
        {onHostSave && (
          <button
            type="button"
            aria-pressed={choice === null}
            onClick={() => setChoice(null)}
            className="flex min-h-[44px] w-full items-center justify-between gap-3 rounded-md bg-control px-3 text-left text-sm hover:bg-accent"
          >
            <span>
              {" "}
              {choice === null
                ? "Use account default"
                : "Reset to account default"}{" "}
              <span className="text-muted-foreground">· {inherited.name}</span>
            </span>
            {choice === null && <IconCheck size={14} aria-hidden />}
          </button>
        )}
        <label className="search-field flex w-full items-center gap-2">
          <IconSearch
            size={16}
            aria-hidden
            className="shrink-0 text-muted-foreground"
          />
          <input
            autoFocus={Boolean(onHostSave)}
            data-autofocus
            type="search"
            aria-label="Search themes"
            placeholder="Search themes"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="h-10 w-full min-w-0 !border-0 !bg-transparent !p-0 text-base !shadow-none sm:text-sm"
          />
        </label>
        <div className="grid max-h-[min(36dvh,17rem)] auto-rows-[44px] grid-cols-1 gap-1.5 overflow-y-auto overscroll-contain sm:auto-rows-[38px] sm:grid-cols-2">
          {matching.map(([id, theme]) => (
            <button
              type="button"
              key={id}
              aria-pressed={id === choice}
              onClick={() => setChoice(id)}
              className="flex h-full min-w-0 items-center gap-2.5 rounded-md bg-control px-3 text-left text-sm hover:bg-accent aria-pressed:bg-accent aria-pressed:font-semibold"
            >
              <span
                aria-hidden
                className="inline-flex h-6 w-7 shrink-0 items-center justify-center rounded font-mono text-xs"
                style={{
                  background: theme.colors.background,
                  color: theme.colors.foreground,
                }}
              >
                Aa
              </span>
              <span className="min-w-0 flex-1 truncate" title={theme.name}>
                {theme.name}
              </span>
              {id === choice && (
                <IconCheck size={14} className="shrink-0" aria-hidden />
              )}
            </button>
          ))}
          {!matching.length && (
            <p className="col-span-2 py-3 text-sm text-muted-foreground">
              No matching themes.
            </p>
          )}
        </div>
      </fieldset>
      <div
        aria-label="Theme preview"
        className="my-4 rounded-lg p-3 font-mono text-sm"
        style={{ background: colors.background, color: colors.foreground }}
      >
        <span style={{ color: colors.green || "#7acb8b" }}>user@host</span> ~ $
        ls
        <br />
        <span style={{ color: colors.blue || "#729fef" }}>projects/</span>{" "}
        README.md
      </div>
      {error && (
        <p role="alert" className="mb-2 text-sm text-red-500">
          {error}
        </p>
      )}
      <div className="flex justify-end gap-2">
        <Button
          size="sm"
          variant="secondary"
          disabled={saving}
          onClick={onClose}
        >
          {onHostSave ? "Back" : "Cancel"}
        </Button>
        <Button size="sm" disabled={saving} onClick={save}>
          Save theme
        </Button>
      </div>
    </div>
  );
  return onHostSave ? (
    content
  ) : (
    <Dialog
      opened
      title="Terminal settings"
      onClose={() => !saving && onClose()}
    >
      {content}
    </Dialog>
  );
}
