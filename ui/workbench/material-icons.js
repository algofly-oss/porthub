import { registerExtension } from "@codingame/monaco-vscode-api/extensions";
import manifestUrl from "../node_modules/material-icon-theme/dist/material-icons.json?url";

const theme = registerExtension({
  name: "material-icon-theme", publisher: "PKief", version: "5.41.0",
  engines: {vscode: "*"},
  contributes: {iconThemes: [{id: "material-icon-theme", label: "Material Icon Theme", path: "./dist/material-icons.json"}]},
}, undefined, {system: true});
theme.registerFileUrl("dist/material-icons.json", manifestUrl, "application/json");
const icons = import.meta.glob("../node_modules/material-icon-theme/icons/*.svg", {query: "?url", import: "default", eager: true});
for (const [file, url] of Object.entries(icons)) {
  theme.registerFileUrl("icons/" + file.split("/").pop(), url, "image/svg+xml");
}
