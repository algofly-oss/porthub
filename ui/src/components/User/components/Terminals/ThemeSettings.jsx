import { useState } from "react";
import axios from "axios";
import { useDispatch } from "react-redux";
import { authActions } from "@/redux/features/authSlice";
import apiRoutes from "@/shared/routes/apiRoutes";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { themes, terminalTheme } from "./themes.mjs";

export default function ThemeSettings({ preferences, onClose }) {
  const [choice, setChoice] = useState(
    preferences?.terminal_theme || "default",
  );
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const dispatch = useDispatch();
  const { colors } = terminalTheme(choice);
  async function save() {
    if (saving) return;
    setSaving(true);
    try {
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
    }
  }
  return (
    <Dialog
      opened
      title="Terminal settings"
      onClose={() => !saving && onClose()}
    >
      <fieldset disabled={saving} className="space-y-2">
        <legend className="mb-2 text-sm font-medium">Color theme</legend>
        <div className="grid grid-cols-2 gap-2">
          {Object.entries(themes).map(([id, theme]) => (
            <button
              type="button"
              key={id}
              aria-pressed={id === choice}
              onClick={() => setChoice(id)}
              className="flex min-h-11 items-center gap-2 rounded-md bg-control px-3 text-left text-sm hover:bg-accent aria-pressed:bg-accent aria-pressed:font-semibold"
            >
              <span
                aria-hidden
                className="rounded px-1.5 font-mono text-xs"
                style={{
                  background: theme.colors.background,
                  color: theme.colors.foreground,
                }}
              >
                Aa
              </span>
              {theme.name}
            </button>
          ))}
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
          Cancel
        </Button>
        <Button size="sm" disabled={saving} onClick={save}>
          Save theme
        </Button>
      </div>
    </Dialog>
  );
}
