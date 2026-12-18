// A pane ID is a leaf. A divider follows its two children in the saved array.
// Keeping this flat also lets deeply split workspaces use the existing JSON API.
function flatLayout(group, ids) {
  const axis = group.axis === "column" ? "column" : "row";
  const tokens = [];
  function fill(start, end) {
    if (end - start === 1) {
      const id = ids[start];
      tokens.push(id);
      return group.weights?.[id] > 0 ? group.weights[id] : 1;
    }
    const mid = Math.floor((start + end) / 2);
    const first = fill(start, mid), second = fill(mid, end);
    tokens.push({ axis, ratio: first / (first + second) });
    return first + second;
  }
  if (ids.length) fill(0, ids.length);
  return tokens;
}

export function paneLayout(group) {
  if (!Array.isArray(group.tiles)) return flatLayout(group, group.ids);
  const missing = new Set(group.ids), stack = [], tiles = [];
  // A detach, close or concurrent edit may remove either child of a divider.
  for (const token of group.tiles) {
    if (typeof token === "string") {
      const present = missing.delete(token);
      if (present) tiles.push(token);
      stack.push(present);
    } else {
      if (stack.length < 2 || !["row", "column"].includes(token?.axis) ||
          !(token.ratio > 0 && token.ratio < 1)) return flatLayout(group, group.ids);
      const right = stack.pop(), left = stack.pop();
      if (left && right) tiles.push(token);
      stack.push(left || right);
    }
  }
  if (stack.length !== 1) return flatLayout(group, group.ids);
  if (missing.size) {
    const hadPanes = tiles.length > 0;
    tiles.push(...flatLayout(group, [...missing]));
    if (hadPanes) tiles.push({ axis: "row", ratio: 0.5 });
  }
  return tiles;
}

export function dockPanes(group, moved, target, side) {
  const tiles = paneLayout(group), incoming = paneLayout(moved);
  const index = tiles.indexOf(target);
  const axis = side ? (["top", "bottom"].includes(side) ? "column" : "row") : group.axis || "row";
  const divider = { axis, ratio: 0.5 };
  if (index < 0) tiles.push(...incoming, divider);
  else {
    const before = side === "top" || side === "left";
    tiles.splice(index, 1, ...(before ? [...incoming, target] : [target, ...incoming]), divider);
  }
  return { ...group, tiles, ids: tiles.filter(t => typeof t === "string"),
    axis: tiles.at(-1).axis, focus: moved.focus, split: true,
    sessionTitles: { ...group.sessionTitles, ...moved.sessionTitles } };
}

export function paneGeometry(group) {
  const tiles = paneLayout(group), panes = new Map(), dividers = [];
  let cursor = tiles.length;
  function place(left, top, right, bottom) {
    const index = --cursor, token = tiles[index];
    if (typeof token === "string") {
      panes.set(token, { left, top, right, bottom });
      return token;
    }
    const horizontal = token.axis === "row";
    const length = horizontal ? right - left : bottom - top;
    const at = (horizontal ? left : top) + length * token.ratio;
    const second = place(horizontal ? at : left, horizontal ? top : at, right, bottom);
    dividers.push({ index, ...token, at, left, top, right, bottom, length, second });
    return place(left, top, horizontal ? at : right, horizontal ? bottom : at);
  }
  if (tiles.length) place(0, 0, 100, 100);
  return { panes, dividers };
}
