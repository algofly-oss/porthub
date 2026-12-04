import { useEffect, useRef, useState } from "react";
import axios from "axios";
import { WorkspaceSync } from "@/components/User/components/Terminals/workspace-sync.mjs";

export default function useAccountUiState(owner, section, defaults, clean) {
  const [state, setState] = useState(defaults);
  const [error, setError] = useState("");
  const [ready, setReady] = useState(false);
  const sync = useRef(null);
  useEffect(() => {
    setReady(false);
    if (!owner) { setState(defaults); return; }
    const ctl = new AbortController();
    const url = "/api/auth/ui-state/" + section;
    const writer = new WorkspaceSync({
      read: async () => (await axios.get(url, { signal: ctl.signal })).data,
      write: async value => { const { data } = await axios.put(url, value, { signal: ctl.signal }); clean(); return data; },
      changed: setState, failed: setError,
    });
    sync.current = writer;
    let initialized = false;
    const refresh = async () => {
      if (document.hidden || ctl.signal.aborted) return;
      if (initialized) return writer.sync();
      try {
        const record = await writer.read();
        if (ctl.signal.aborted) return;
        const value = { ...defaults, ...(record.state || {}) };
        writer.initialize(record, value); initialized = true;
        setState(value); setReady(true); setError("");
        if (record.state) clean();
        void writer.sync();
      } catch { if (!ctl.signal.aborted) setError("Could not sync account preferences. Retrying…"); }
    };
    void refresh();
    const timer = setInterval(refresh, 3000);
    window.addEventListener("online", refresh);
    return () => { writer.close(); ctl.abort(); clearInterval(timer); window.removeEventListener("online", refresh); sync.current = null; };
  }, [owner, section, defaults, clean]);
  useEffect(() => { if (ready) sync.current?.edit(state); }, [state, ready]);
  return [state, setState, error, ready];
}
