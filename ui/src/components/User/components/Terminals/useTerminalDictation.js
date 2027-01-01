import { useLayoutEffect, useRef, useState } from "react";
import axios from "axios";
import { BrowserDictation, ENGLISH_MODEL, dictationLocation, transcribeSegment } from "@/lib/keyboardDictation.mjs";
import { VoiceRecorder } from "@/lib/keyboardRecorder.mjs";

export default function useTerminalDictation({ shell, actions, ready, onError }) {
  const current = useRef(null);
  const [phase, setPhase] = useState("idle");

  function cancel() {
    const session = current.current;
    if (!session) return;
    current.current = null;
    session.controller.abort();
    session.client?.dispose();
    void session.recorder.stop(false);
  }

  // A browser tab switch only hides the page. Leave the microphone and its
  // in-flight requests alone until navigation, disconnect or an explicit stop.
  useLayoutEffect(() => {
    setPhase("idle");
    if (!ready) return;
    const leave = () => {
      cancel();
      setPhase("idle");
    };
    window.addEventListener("pagehide", leave);
    return () => {
      window.removeEventListener("pagehide", leave);
      cancel();
    };
  }, [ready]);

  useLayoutEffect(() => {
    const session = current.current;
    if (!session || session.shell === shell) return;
    // flush() emits synchronously. Seal the old pane's audio before retargeting
    // subsequent frames, even if recognition of earlier segments is still busy.
    session.recorder.flush();
    session.shell = shell;
  }, [shell]);

  async function start() {
    const target = actions.current.get(shell);
    if (!ready || !target || current.current) return;
    if (!navigator.mediaDevices?.getUserMedia) {
      onError("Microphone access requires HTTPS or localhost.");
      return;
    }
    const session = {
      shell, controller: new AbortController(), queue: Promise.resolve(), pending: 0,
      typed: new WeakSet(),
    };
    const { signal } = session.controller;
    const valid = () => current.current === session && actions.current.has(session.shell);
    const fail = message => {
      if (current.current !== session) return;
      cancel();
      setPhase("idle");
      onError(message);
    };
    const segment = bytes => {
      const destination = session.shell;
      const receiver = actions.current.get(destination);
      // A reconnect registers new actions even if the session ID is reused.
      const attached = () => current.current === session && actions.current.get(destination) === receiver;
      if (!receiver || !attached()) return;
      if (session.pending >= 3) return fail("Dictation is falling behind. Try server mode in VKeyboard.");
      session.pending++;
      session.queue = session.queue.then(async () => {
        if (!attached()) return;
        const { text } = await transcribeSegment(bytes, session.settings, session.client, signal);
        // Dictation inserts a single line. Only the user can press Enter.
        const line = text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ").trim();
        if (line && attached()) {
          receiver.pasteDictation((session.typed.has(receiver) ? " " : "") + line);
          session.typed.add(receiver);
        }
      }).catch(error => fail(error.response?.data?.detail || "Terminal dictation failed."))
        .finally(() => { session.pending--; });
    };
    session.recorder = new VoiceRecorder({segment, failed: fail});
    current.current = session;
    if (window.matchMedia("(pointer: fine)").matches) target.focus();
    setPhase("starting");
    try {
      const {data} = await axios.get("/api/keyboard/speech", {signal});
      if (!valid()) return fail("Terminal disconnected.");
      const model = data.models.find(item => item.id === data.settings.model);
      if (!data.settings.enabled || !model?.installed || !model.languages.includes("en")) {
        return fail("Enable an English dictation model in VKeyboard settings.");
      }
      const useBrowser = model.id === ENGLISH_MODEL && dictationLocation() === "browser";
      session.settings = {model: model.id, language: "en", translate: false, useBrowser};
      if (useBrowser) session.client = new BrowserDictation();
      await session.recorder.start();
      if (!valid()) return fail("Terminal disconnected.");
      session.client?.prepare();
      setPhase("listening");
    } catch (error) {
      fail(error.name === "NotAllowedError" ? "Allow microphone access to dictate into the terminal." : "Could not start terminal dictation.");
    }
  }

  async function toggle() {
    if (phase === "finishing") return;
    if (!current.current) return start();
    const session = current.current;
    if (phase === "listening") {
      setPhase("finishing");
      await session.recorder.stop();
      await session.queue;
    }
    if (current.current === session) {
      cancel();
      setPhase("idle");
    }
  }

  const busy = phase === "finishing";
  const labels = {
    idle: "Dictate into terminal",
    starting: "Cancel terminal dictation",
    listening: "Stop terminal dictation",
    finishing: "Finishing dictation",
  };
  return {
    label: labels[phase],
    active: phase !== "idle",
    busy,
    disabled: !ready || busy,
    toggle,
  };
}
