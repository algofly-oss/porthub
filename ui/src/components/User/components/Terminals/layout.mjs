export function restoreLayout(saved, sessions) {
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
    const at = group.ids.indexOf(paneId);
    const ids = [...group.ids];
    ids.splice(
      at < 0 ? ids.length : at + Number(side === "right"),
      0,
      ...moved.ids,
    );
    groups[index] = {
      ...group,
      sessionTitles: { ...group.sessionTitles, ...moved.sessionTitles },
      ids,
      weights: { ...group.weights, ...moved.weights },
      split: true,
      focus: moved.focus,
    };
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
