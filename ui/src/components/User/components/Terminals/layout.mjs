import { dockPanes, paneLayout } from "./pane-layout.mjs";

export const DEFAULT_FONT_SIZE = 14;
export const MIN_FONT_SIZE = 8;
export const MAX_FONT_SIZE = 32;

export function terminalFontSize(value) {
  return Number.isInteger(value) && value >= MIN_FONT_SIZE && value <= MAX_FONT_SIZE
    ? value : DEFAULT_FONT_SIZE;
}

export function savedWorkspace(layout, sessions) {
  const ids = new Set(layout.groups.flatMap((group) => group.ids));
  return {
    ...layout,
    sessionRefs: sessions
      .filter(
        (session) => ids.has(session.id) && session.hostId && !session.revoked,
      )
      .map(({ id, hostId, workspaceId, fontSize, files }) => ({
        id, hostId, ...(workspaceId && { workspaceId }),
        ...(files && { files }),
        ...(terminalFontSize(fontSize) !== DEFAULT_FONT_SIZE && { fontSize }),
      })),
  };
}

export function recoverSessions(saved, live, hosts) {
  const known = new Set(live.map((session) => session.id));
  const workspaces = new Set(live.filter(s => s.workspaceId).map(s => s.hostId + ":" + s.workspaceId));
  const allowed = new Map(hosts.map((host) => [host.id, host]));
  const members = new Set(
    (Array.isArray(saved?.groups) ? saved.groups : []).flatMap((group) =>
      Array.isArray(group?.ids) ? group.ids : [],
    ),
  );
  const preferences = new Map();
  const lost = [];
  for (const ref of Array.isArray(saved?.sessionRefs)
    ? saved.sessionRefs
    : []) {
    if (members.has(ref?.id))
      preferences.set(ref.workspaceId || ref.id, {fontSize: terminalFontSize(ref.fontSize), ...(ref.files && {files: ref.files})});
    const host = allowed.get(ref?.hostId);
    if (
      !host ||
      typeof ref.id !== "string" ||
      !members.has(ref.id) ||
      known.has(ref.id) ||
      (ref.workspaceId && workspaces.has(ref.hostId + ":" + ref.workspaceId))
    )
      continue;
    known.add(ref.id);
    lost.push({
      id: ref.id,
      hostId: host.id,
      workspaceId: ref.workspaceId,
      name: host.name,
      recovering: true,
    });
  }
  return [...live, ...lost].map(session => ({
    ...session, fontSize: terminalFontSize(saved?.newTerminalFontSize),
    ...preferences.get(session.workspaceId || session.id),
  }));
}

export function restoreLayout(saved, sessions) {
  // Another viewer may already have replaced a disconnected SSH session.
  // Match its stable workspace identity before restoring names and ordering.
  for (const ref of Array.isArray(saved?.sessionRefs) ? saved.sessionRefs : []) {
    if (!ref.workspaceId || sessions.some(s => s.id === ref.id)) continue;
    const replacement = sessions.find(s => s.workspaceId === ref.workspaceId && s.hostId === ref.hostId);
    if (replacement && Array.isArray(saved.groups)) saved = replaceSession(saved, ref.id, replacement.id);
  }
  const remaining = new Set(sessions.map((s) => s.id));
  const groups = [];
  for (const g of Array.isArray(saved?.groups) ? saved.groups : []) {
    if (!Array.isArray(g.ids)) continue;
    const ids = g.ids.filter((id) => remaining.delete(id));
    if (ids.length)
      groups.push({
        ...g,
        id: ids.includes(g.id) ? g.id : ids[0],
        ids,
        focus: ids.includes(g.focus) ? g.focus : ids[0],
      });
  }
  for (const id of remaining)
    groups.push({ id, ids: [id], focus: id, split: false });
  return {
    groups,
    active:
      saved?.active === "catalog" || groups.some((g) => g.id === saved?.active)
        ? saved.active
        : saved?.active && groups.length
          ? groups[0].id
          : "catalog",
  };
}
export function moveGroup(layout, source, target, position, paneId, side) {
  if (source === target) return layout;
  const moved = layout.groups.find((g) => g.id === source);
  if (!moved || !layout.groups.some((g) => g.id === target)) return layout;
  const groups = layout.groups.filter((g) => g !== moved),
    index = groups.findIndex((g) => g.id === target);
  if (position === "merge") {
    const group = groups[index];
    groups[index] = dockPanes(group, moved, paneId, side);
    return { groups, active: group.id };
  }
  groups.splice(index + (position === "after" ? 1 : 0), 0, moved);
  return { groups, active: moved.id };
}
export function detach(layout, id) {
  const group = layout.groups.find((g) => g.ids.includes(id));
  if (!group || group.ids.length < 2) return layout;
  const rest = group.ids.filter((value) => value !== id);
  const next = layout.groups.flatMap((g) =>
    g !== group
      ? [g]
      : [
          {
            ...g,
            id: rest.includes(g.id) ? g.id : rest[0],
            ids: rest,
            ...(group.tiles && { tiles: paneLayout({ ...group, ids: rest }) }),
            focus: rest.includes(g.focus) ? g.focus : rest[0],
          },
          {
            id,
            ids: [id],
            focus: id,
            split: false,
            title: group.sessionTitles?.[id],
            sessionTitles: group.sessionTitles?.[id]
              ? { [id]: group.sessionTitles[id] }
              : undefined,
          },
        ],
  );
  return { groups: next, active: id };
}

export function removeSession(layout, id) {
  const index = layout.groups.findIndex((group) => group.ids.includes(id));
  if (index < 0) return layout;
  const group = layout.groups[index];
  const ids = group.ids.filter((member) => member !== id);
  const groups = [...layout.groups];
  const nextId = group.id === id ? ids[0] : group.id;
  if (ids.length) {
    groups[index] = {
      ...group,
      id: nextId,
      ...(group.tiles && { tiles: paneLayout({ ...group, ids }) }),
      ids,
      focus: group.focus === id ? ids[0] : group.focus,
      split: ids.length > 1 && group.split,
    };
  } else {
    groups.splice(index, 1);
  }
  return {
    groups,
    active:
      layout.active !== group.id
        ? layout.active
        : nextId || groups[Math.min(index, groups.length - 1)]?.id || "catalog",
  };
}

export function dropPane(layout, id, target) {
  const source = layout.groups.find((g) => g.ids.includes(id));
  if (!source || source.ids.length < 2 || target.paneId === id) return layout;
  if (target.type === "merge" && target.id === source.id) {
    if (!source.ids.includes(target.paneId)) return layout;
    const rest = { ...source, ids: source.ids.filter(member => member !== id) };
    const group = dockPanes(rest, { ids: [id], focus: id }, target.paneId, target.side);
    return { groups: layout.groups.map(g => g === source ? group : g), active: group.id };
  }
  const detached = detach(layout, id);
  if (!target.id) {
    const tab = detached.groups.find((g) => g.id === id);
    return {
      ...detached,
      groups: [...detached.groups.filter((g) => g !== tab), tab],
    };
  }
  const destination =
    source.id === target.id
      ? detached.groups.find(g => g.id !== id && g.ids.some(member => source.ids.includes(member)))?.id
      : target.id;
  return moveGroup(detached, id, destination, target.type, target.paneId, target.side);
}

export function replaceSession(layout, oldId, newId) {
  if (oldId === newId) return layout;
  if (layout.groups.some((group) => group.ids.includes(newId))) {
    layout = removeSession(layout, newId);
  }
  const replaceKey = (values) => {
    if (!values || !(oldId in values)) return values;
    const copy = { ...values, [newId]: values[oldId] };
    delete copy[oldId];
    return copy;
  };
  return {
    ...layout,
    active: layout.active === oldId ? newId : layout.active,
    groups: layout.groups.map((g) =>
      !g.ids.includes(oldId)
        ? g
        : {
            ...g,
            id: g.id === oldId ? newId : g.id,
            focus: g.focus === oldId ? newId : g.focus,
            ids: g.ids.map((id) => (id === oldId ? newId : id)),
            ...(g.tiles && { tiles: g.tiles.map(t => t === oldId ? newId : t) }),
            weights: replaceKey(g.weights),
            sessionTitles: replaceKey(g.sessionTitles),
          },
    ),
  };
}

function titleKey(group, sessions) {
  const session = sessions.find(s => s.id === group.id) || sessions.find(s => s.id === group.ids[0]);
  return (group.ids.length === 1 ? "terminal:" : "workspace:") + (session?.workspaceId || group.id);
}
export function rememberTitle(titles, group, sessions, name) {
  const key = titleKey(group, sessions);
  return Object.fromEntries([...Object.entries(titles || {}).filter(([id]) => id !== key).slice(-511), [key, name]]);
}
export function restoreTitles(layout, sessions, titles) {
  const valid = value => typeof value === "string" && value.trim() && value.length <= 120;
  return { ...layout, groups: layout.groups.map(group => {
    const sessionTitles = { ...group.sessionTitles };
    for (const id of group.ids) {
      const name = titles?.[titleKey({ id, ids: [id] }, sessions)];
      if (valid(name)) sessionTitles[id] = name;
    }
    const name = titles?.[titleKey(group, sessions)];
    return { ...group, sessionTitles, ...(valid(name) ? { title: name } : {}) };
  }) };
}
