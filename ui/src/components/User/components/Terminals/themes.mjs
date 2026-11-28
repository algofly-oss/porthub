const ansiKeys = [
  "black",
  "red",
  "green",
  "yellow",
  "blue",
  "magenta",
  "cyan",
  "white",
  "brightBlack",
  "brightRed",
  "brightGreen",
  "brightYellow",
  "brightBlue",
  "brightMagenta",
  "brightCyan",
  "brightWhite",
];
function palette(
  name,
  background,
  foreground,
  cursor,
  selectionBackground,
  values,
) {
  const colors = Object.fromEntries(
    values.split(" ").map((value, i) => [ansiKeys[i], "#" + value]),
  );
  return {
    name,
    colors: {
      background,
      foreground,
      cursor,
      cursorAccent: background,
      selectionBackground,
      ...colors,
    },
  };
}
export const themes = {
  default: {
    name: "Default black",
    colors: { background: "#000000", foreground: "#e1e5eb" },
  },
  ubuntu: palette("Ubuntu Native", "#300a24", "#eeeeec", "#eeeeec", "#75405b", "2e3436 cc0000 4e9a06 c4a000 3465a4 75507b 06989a d3d7cf 555753 ef2929 8ae234 fce94f 729fcf ad7fa8 34e2e2 eeeeec"),
  "one-dark": palette(
    "One Dark",
    "#282c34",
    "#abb2bf",
    "#528bff",
    "#3e4451",
    "282c34 e06c75 98c379 e5c07b 61afef c678dd 56b6c2 abb2bf 5c6370 e06c75 98c379 e5c07b 61afef c678dd 56b6c2 ffffff",
  ),
  dracula: palette(
    "Dracula",
    "#282a36",
    "#f8f8f2",
    "#f8f8f2",
    "#44475a",
    "21222c ff5555 50fa7b f1fa8c bd93f9 ff79c6 8be9fd f8f8f2 6272a4 ff6e6e 69ff94 ffffA5 d6acff ff92df a4ffff ffffff",
  ),
  "solarized-dark": palette(
    "Solarized Dark",
    "#002b36",
    "#93a1a1",
    "#839496",
    "#073642",
    "073642 dc322f 859900 b58900 268bd2 d33682 2aa198 eee8d5 002b36 cb4b16 586e75 657b83 839496 6c71c4 93a1a1 fdf6e3",
  ),
  light: palette(
    "Light",
    "#fafafa",
    "#24292f",
    "#0969da",
    "#cce5ff",
    "24292f b42318 116329 805600 0550ae 6639ba 096b72 6e7781 57606a cf222e 1a7f37 946200 0969da 8250df 1b7c83 8c959f",
  ),
};
export function terminalTheme(id) {
  return Object.hasOwn(themes, id) ? themes[id] : themes.default;
}
