import { IconServer } from "@tabler/icons-react";

// Shared by the lazy view boundary and its first inventory request so refresh
// keeps one stable, themed surface while the saved workspace is restored.
export default function TerminalWorkspaceLoading() {
  return (
    <section
      aria-label="Loading terminals"
      aria-busy="true"
      className="flex h-full min-h-0 min-w-0 flex-col overflow-hidden bg-background text-foreground"
    >
      <div className="flex min-h-11 shrink-0 items-center gap-1.5 overflow-hidden border-b border-border pl-1.5 pr-2 py-1 sm:pr-4">
        <span className="inline-flex h-11 w-40 shrink-0 items-center gap-2 rounded-lg border border-border bg-control px-3 text-sm sm:h-9">
          <IconServer size={16} aria-hidden="true" /> All Hosts
        </span>
        <span aria-hidden="true" className="hidden h-9 w-40 rounded-lg bg-surface motion-safe:animate-pulse sm:block" />
      </div>
      <div className="space-y-5 overflow-hidden px-3 pt-3 sm:px-5">
        <div aria-hidden="true" className="space-y-2 motion-safe:animate-pulse">
          <div className="h-10 rounded-lg bg-control" />
          <div className="h-9 w-32 rounded-lg bg-surface" />
        </div>
        <p role="status" className="text-sm text-muted-foreground">
          Restoring your terminal workspace…
        </p>
        <div
          aria-hidden="true"
          className="grid gap-2 motion-safe:animate-pulse [grid-template-columns:repeat(auto-fill,minmax(min(100%,16rem),1fr))]"
        >
          {Array.from({ length: 6 }, (_, i) => (
            <div key={i} className="flex h-[4.25rem] items-center gap-3 rounded-xl bg-surface px-3">
              <span className="h-10 w-10 shrink-0 rounded-xl bg-control" />
              <span className="min-w-0 flex-1 space-y-2">
                <span className="block h-2.5 w-1/2 rounded bg-control" />
                <span className="block h-2 w-3/4 rounded bg-control" />
              </span>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
