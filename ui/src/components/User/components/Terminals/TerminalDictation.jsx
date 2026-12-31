import { useLayoutEffect, useRef, useState } from "react";
import { IconLoader2, IconMicrophone, IconPlayerStop } from "@tabler/icons-react";
import axios from "axios";
import { Button } from "@/components/ui/button";
import { BrowserDictation, ENGLISH_MODEL, dictationLocation, transcribeSegment } from "@/lib/keyboardDictation.mjs";
import { VoiceRecorder } from "@/lib/keyboardRecorder.mjs";

export default function TerminalDictation({ shell, actions, ready, onError }) {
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

  // Keep late transcripts out of a different tab, pane or reconnected PTY.
  useLayoutEffect(() => {
    setPhase("idle");
    const hide = () => {
      if (document.hidden) {
        cancel();
        setPhase("idle");
      }
    };
    document.addEventListener("visibilitychange", hide);
    return () => {
      document.removeEventListener("visibilitychange", hide);
      cancel();
    };
  }, [shell, ready]);

  async function start() {
    const target = actions.current.get(shell);
    if (!target || current.current) return;
    if (!navigator.mediaDevices?.getUserMedia) {
      onError("Microphone access requires HTTPS or localhost.");
      return;
    }
    const session = { controller: new AbortController(), queue: Promise.resolve(), pending: 0 };
    const { signal } = session.controller;
    const valid = () => current.current === session && actions.current.get(shell) === target;
    const fail = message => {
      if (current.current !== session) return;
      cancel();
      setPhase("idle");
      onError(message);
    };
    const segment = bytes => {
      if (!valid()) return;
      if (session.pending >= 3) return fail("Dictation is falling behind. Try server mode in VKeyboard.");
      session.pending++;
      session.queue = session.queue.then(async () => {
        if (!valid()) return;
        const { text } = await transcribeSegment(bytes, session.settings, session.client, signal);
        // Dictation inserts a single line. Only the user can press Enter.
        const line = text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ").trim();
        if (line && valid()) {
          target.pasteDictation((session.hasText ? " " : "") + line);
          session.hasText = true;
        }
      }).catch(error => fail(error.response?.data?.detail || "Terminal dictation failed."))
        .finally(() => { session.pending--; });
    };
    session.recorder = new VoiceRecorder({segment, failed: fail});
    current.current = session;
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
  const label = labels[phase];
  return (
    <Button type="button" variant="ghost" size="icon" aria-label={label}
      title={label} disabled={!ready} aria-disabled={!ready || busy}
      onMouseDown={event => event.preventDefault()} onClick={toggle}
      className="h-11 w-11 shrink-0 rounded-lg focus-visible:ring-2 sm:h-8 sm:w-8 md:h-8 md:w-8 [@media(pointer:coarse)]:h-11 [@media(pointer:coarse)]:w-11">
      {busy ? <IconLoader2 size={17} className="motion-safe:animate-spin" aria-hidden="true"/> :
        phase === "idle" ? <IconMicrophone size={18} aria-hidden="true"/> :
          <IconPlayerStop size={17} className="fill-red-500 text-red-500" aria-hidden="true"/>}
      <span role="status" className="sr-only">{phase === "listening" ? "Listening" : busy ? label : ""}</span>
    </Button>
  );
}
