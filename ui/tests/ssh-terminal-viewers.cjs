const assert = require("node:assert/strict");
const path = require("node:path");
const { checkPresence, checkDrops } = require("./terminal-drop-presence.cjs");
const { launchBrowser } = require("./browser.cjs");
async function pickImage(page) {
  const chooser = page.waitForEvent("filechooser");
  await page.getByRole("menuitem", { name: "Upload image", exact: true }).click();
  await (await chooser).setFiles({ name: "photo.png", mimeType: "image/png", buffer: Buffer.from([1, 2, 3]) });
}

// A fullscreen program redraws its status line at the last row of the negotiated PTY.
function acknowledgeLayout(ws, message) {
  ws.send(JSON.stringify({ type: "size", cols: message.cols, rows: message.rows }));
  ws.send(Buffer.from(`\x1b[2J\x1b[H\x1b[${message.rows};1Hkeyboard-test-status`));
}

async function checkKeyboardResize(page, stream) {
  stream.send(Buffer.from("\x1b[?1049h"));
  // On mobile the software keyboard may change only the visual viewport.
  const setKeyboard = open => page.evaluate(open => {
    if (open) Object.defineProperty(visualViewport, "height", { configurable: true, value: 550 });
    else delete visualViewport.height;
    visualViewport.dispatchEvent(new Event("resize"));
  }, open);
  const checkStatus = async minimumRows => {
    await page.waitForFunction(minimum => {
      const rows = [...document.querySelectorAll(".xterm-rows > div")];
      return rows.length > minimum && rows.at(-1)?.textContent.includes("keyboard-test-status") &&
        rows.filter(row => row.textContent.includes("keyboard-test-status")).length === 1;
    }, minimumRows);
    return page.locator(".xterm-rows > div").count();
  };
  await setKeyboard(true);
  const small = await checkStatus(0);
  await setKeyboard(false);
  await checkStatus(small);
  stream.send(Buffer.from("\x1b[?1049l"));
}

(async () => {
  const base = new URL(process.env.PORTHUB_TEST_UI_URL);
  assert(["127.0.0.1", "localhost"].includes(base.hostname));
  const browser = await launchBrowser();
  const { makeDemoData, handleDemoRequest } = await import(
    "../src/shared/demo/data.mjs"
  );
  try {
    for (const [width, permission] of [[1440,"read"],[402,"read"],[1440,"control"],[402,"control"]]) {
      const context = await browser.newContext({
        viewport: { width, height: 900 },
        serviceWorkers: "block",
      });
      await context.addInitScript(() => {
        delete Object.getPrototypeOf(navigator).serviceWorker;
      });
      const page = await context.newPage();
      const capture = async (p, label) => {
        if (process.env.PORTHUB_TEST_SCREENSHOT_DIR)
          await p.screenshot({
            path: path.join(
              process.env.PORTHUB_TEST_SCREENSHOT_DIR,
              label + "-" + width + "-" + permission + ".png",
            ),
          });
      };
      const host = {
        id: "miro",
        name: "Miro",
        host: "miro.test",
        port: 22,
        username: "tester",
        terminalTheme: permission === "read" ? "ubuntu" : "default",
      };
      const guestPath = "/s/terminal/test-capability";
      const guestUrl = new URL(guestPath, base).href;
      const state = makeDemoData();
      let virtualPresent = true;
      const virtualProfile = { ...host, id: "virtual-profile", name: "miro-via-luna", machineId: "virtual-machine" };
      const virtualMachine = { id: "virtual-machine", name: "miro-via-luna", kind: "virtual_host", privateAddresses: ["miro-via-luna.phub"] };
      let share = false, expiresAt = null;
      let sharePassword;
      const customPassword = "My phrase 🔐 + symbols! " + "x".repeat(80);
      let guestStream;
      await page.route("**/api/**", async (route) => {
        const req = route.request(),
          url = new URL(req.url());
        let json;
        if (url.pathname === "/api/ssh-hosts")
          json = { hosts: [host, virtualProfile], machines: virtualPresent ? [virtualMachine] : [], groups: [] };
        else if (url.pathname === "/api/ssh-sessions")
          json =
            req.method() === "GET"
              ? { sessions: [] }
              : {
                  id: "session",
                  hostId: host.id,
                  name: host.name,
                  username: host.username,
                };
        else if (url.pathname.endsWith("/share")) {
          if (req.method() === "POST") {
            assert.equal(req.postDataJSON().permission, permission);
            sharePassword = req.postDataJSON().password;
            expiresAt = req.postDataJSON().expiresAt;
            share = true;
          }
          if (req.method() === "DELETE") share = false;
          if (req.method() === "PATCH") expiresAt = req.postDataJSON().expiresAt;
          json = {
            expiresAt, active: share,
            url: share ? guestUrl : null,
            permission, passwordRequired: !!sharePassword, password: sharePassword,
          };
        } else if (url.pathname.endsWith("/participants"))
          json = {
            count: 2,
            participants: [
              { id: "person", displayName: "Alex", kind: "browser" },
              { id: "agent", displayName: "Review agent", kind: "agent" },
            ],
          };
        else {
          try {
            json = handleDemoRequest(
              state,
              req.method().toLowerCase(),
              req.url(),
              req.postDataJSON() || {},
            );
          } catch {
            json = {};
          }
        }
        await route.fulfill({ json: json ?? {} });
      });
      let ownerStream, ownerInput = "", ownerSizes = 0, guestSizes = 0;
      let keyboardTest = false;
      await page.routeWebSocket("**/api/ssh-sessions/*/stream", (ws) => {
        ownerStream = ws;
        ws.onMessage(m => {
          if (typeof m !== "string" || !m.startsWith("{")) ownerInput += m.toString();
          else {
            const frame = JSON.parse(m);
            if (frame.type === "resize") ownerSizes++;
            if (keyboardTest && frame.type === "update_viewport") acknowledgeLayout(ws, frame);
          }
        });
        ws.send(JSON.stringify({ type: "ready", cols: 100, rows: 30, replay: false, viewportUpdates: true, participantId: "owner-viewer" }));
        ws.send(Buffer.from("Ready $ "));
      });
      await page.goto(new URL("home?view=terminals", base).href);
      await page.getByRole("button", { name: "Connect to miro-via-luna", exact: true }).waitFor();
      await page.getByRole("button", { name: "Connect to Miro", exact: true }).click();
      const tab = page.getByRole("tab", { name: "Miro", exact: true });
      await tab.click();
      const screen = page.locator(".xterm-screen");
      await screen.waitFor();
      await page.waitForFunction(() => document.querySelector(".xterm-rows")?.childElementCount === 30);
      await page.waitForTimeout(350);
      const beforeOwnerHover = ownerSizes;
      await page.locator(".xterm-screen").hover();
      await page.waitForTimeout(350);
      assert.equal(ownerSizes, beforeOwnerHover, "Hover never claims owner viewport dimensions");
      await page.locator(".xterm-screen").click();
      await page.waitForTimeout(100);
      assert(ownerSizes > beforeOwnerHover, "Click claims owner viewport dimensions");
      const ownerImagePath = "/tmp/.porthub-paste-owner/photo.png";
      await page.route("**/api/ssh-sessions/session/image", async route => {
        assert.equal(route.request().method(), "POST");
        assert.equal(route.request().headers()["content-type"], "image/png");
        assert.deepEqual(route.request().postDataBuffer(), Buffer.from([1, 2, 3]));
        await route.fulfill({ json: { path: ownerImagePath } });
      });
      await page.getByRole("button", { name: "Miro terminal actions" }).click();
      await pickImage(page);
      for (let i = 0; i < 100 && !ownerInput.includes(ownerImagePath); i++) await page.waitForTimeout(25);
      assert(ownerInput.includes(ownerImagePath), "The owner's picker pastes into its terminal");
      await checkPresence(page, ownerStream, "owner-viewer", capture);
      await checkDrops(page, "/api/ssh-sessions/session/files", () => ownerInput, true, capture);
      const originalGrid = await screen.boundingBox();
      ownerStream.send(JSON.stringify({ type: "size", cols: 35, rows: 10 }));
      await page.waitForFunction(({ width, height }) => {
        const grid = document.querySelector(".xterm-screen")?.getBoundingClientRect();
        return grid && grid.width < width / 2 && grid.height < height / 2;
      }, originalGrid);
      ownerStream.send(JSON.stringify({ type: "size", cols: 100, rows: 30 }));
      await page.waitForFunction(({ width, height }) => {
        const grid = document.querySelector(".xterm-screen")?.getBoundingClientRect();
        return grid && grid.width === width && grid.height === height;
      }, originalGrid);
      if (width === 402) {
        keyboardTest = true;
        await checkKeyboardResize(page, ownerStream);
        keyboardTest = false;
      }
      const dragPreview = await tab.evaluate(el => {
        const dataTransfer = new DataTransfer();
        let preview;
        dataTransfer.setDragImage = node => { preview = {
          wholeTab: node.hasAttribute("data-tab-drag-preview"),
          hasClose: !!node.querySelector('button[aria-label^="Close "]'),
          hasActions: !!node.querySelector('button[aria-label$="terminal actions"]'),
        }; };
        el.dispatchEvent(new DragEvent("dragstart", { bubbles: true, dataTransfer }));
        el.dispatchEvent(new DragEvent("dragend", { bubbles: true, dataTransfer }));
        return preview;
      });
      assert.deepEqual(dragPreview, { wholeTab: true, hasClose: true, hasActions: true });
      assert.equal(await page.getByRole("dialog", { name: "Share terminal" }).count(), 0);
      assert.equal(await page.getByRole("button", { name: "Share Miro terminal" }).count(), 0);
      if (width === 402) {
        await page.getByRole("button", { name: "Miro terminal actions" }).click();
      } else {
        await tab.click({ button: "right" });
        await page.getByRole("menuitem", { name: "Share terminal" }).waitFor();
        await page.keyboard.press("Escape");
        await page.getByRole("button", { name: "Miro terminal actions" }).click();
      }
      await capture(page, "share-context-menu");
      await page.getByRole("menuitem", { name: "Share terminal" }).click();
      const dialog = page.getByRole("dialog", { name: "Share terminal" });
      assert.equal(await dialog.getByRole("radio", { name: "Can control" }).getAttribute("aria-checked"), "true");
      await capture(page, "share-options");
      if (permission === "read") await dialog.getByRole("radio", { name: "View only" }).click();
      assert.equal(await dialog.getByRole("radio", { name: "Can control" }).getAttribute("aria-checked"), String(permission === "control"));
      const checkBorder = async input => {
        await input.focus();
        const css = await input.evaluate(el => { const s = getComputedStyle(el); return { border: s.borderTopWidth, outline: s.outlineStyle, shadow: s.boxShadow }; });
        assert.equal(css.border, "0px"); assert.equal(css.outline, "none");
        assert(!css.shadow.includes("1px") && !css.shadow.includes("2px"), JSON.stringify(css));
      };
      if (permission === "control") {
        await dialog.locator("label[for=share-password-enabled]").last().click();
        assert(await dialog.getByRole("switch", { name: "Password protection" }).isChecked());
        const password = dialog.getByLabel("Password", { exact: true });
        const first = await password.inputValue();
        assert.equal(first.length, 20, "Enabling protection prefills a random password");
        await dialog.getByRole("button", { name: "Generate random" }).click();
        const second = await password.inputValue();
        assert.notEqual(first, second);
        await dialog.getByRole("button", { name: "Generate random" }).click();
        assert.notEqual(second, await password.inputValue());
        await password.fill("abc");
        await dialog.getByRole("button", { name: "Create link" }).click();
        await dialog.getByRole("alert").getByText("Use a password of 4–1,024 characters.").waitFor();
        assert.equal(share, false);
        await password.fill(customPassword);
        assert.equal(await password.getAttribute("type"), "password");
        await dialog.getByRole("button", { name: "Show password", exact: true }).click();
        assert.equal(await password.getAttribute("type"), "text");
        assert.equal(await password.inputValue(), customPassword);
        await dialog.getByRole("button", { name: "Hide password", exact: true }).click();
        await checkBorder(password);
        await capture(page, "password-owner-input");
        await dialog.locator("label[for=share-password-enabled]").last().click();
        assert(!await dialog.getByRole("switch", { name: "Password protection" }).isChecked());
        await dialog.locator("label[for=share-password-enabled]").last().click();
        assert(await dialog.getByRole("switch", { name: "Password protection" }).isChecked());
        assert.equal(await password.inputValue(), customPassword, "Toggling protection preserves the custom password");
      }
      await dialog.getByRole("button", { name: "Create link" }).click();
      await dialog.getByText(sharePassword ? "Password protection active" : "No password protection", { exact: true }).waitFor();
      if (sharePassword) {
        assert.equal(sharePassword, customPassword);
        const ownerPassword = dialog.getByLabel("Share password");
        assert.equal(await ownerPassword.getAttribute("type"), "password");
        await dialog.getByRole("button", { name: "Show password", exact: true }).click();
        assert.equal(await ownerPassword.getAttribute("type"), "text");
        assert.equal(await ownerPassword.inputValue(), customPassword);
        await dialog.getByRole("button", { name: "Copy password", exact: true }).waitFor();
        await capture(page, "password-owner-reveal");
        await dialog.getByRole("button", { name: "Hide password", exact: true }).click();
      }
      await dialog.getByText("Review agent").waitFor();
      assert.equal(
        await dialog.getByLabel("Shared terminal URL").inputValue(),
        guestUrl,
      );
      await dialog.getByRole("button", {name:"Change", exact:true}).click();
      await dialog.locator("label[for=share-expiry-enabled]").last().click();
      await dialog.getByLabel("Expiry duration").fill("2");
      await dialog.getByLabel("Expiry unit").selectOption("hours");
      await dialog.getByRole("button", {name:"Save expiry", exact:true}).click();
      await dialog.getByText(/remaining$/).waitFor();
      assert(expiresAt > Date.now() + 7100000);
      assert.equal(await dialog.getByLabel("Shared terminal URL").inputValue(), guestUrl);
      if (sharePassword) {
        const linkRow = await dialog.getByLabel("Shared terminal URL").evaluate(el => el.parentElement.getBoundingClientRect().toJSON());
        const passwordRow = await dialog.getByRole("button", {name:"Copy password",exact:true}).evaluate(el => el.parentElement.getBoundingClientRect().toJSON());
        assert(Math.abs(linkRow.height - passwordRow.height) < 1 && Math.abs(linkRow.width - passwordRow.width) < 1, "Link and password rows have matching geometry");
      }
      const geometry = await dialog.evaluate(el => ({left: el.scrollLeft, width: el.clientWidth, scroll: el.scrollWidth, overflows: [...el.querySelectorAll("*")].filter(child => child.getBoundingClientRect().right > el.getBoundingClientRect().right + 1 || child.getBoundingClientRect().left < el.getBoundingClientRect().left - 1).map(child => ({tag:child.tagName,cls:child.className, left:child.getBoundingClientRect().left,width:child.getBoundingClientRect().width})).slice(0,10)}));
      assert(geometry.left === 0 && geometry.scroll <= geometry.width + 1, JSON.stringify(geometry));
      await capture(page, "share-owner");
      await dialog.locator(".mantine-Modal-close").click();
      const actions = page.getByRole("button", { name: "Miro terminal actions" });
      const badge = actions.getByLabel("2 guests connected");
      await badge.waitFor();
      if (width === 402) {
        const label = await tab.locator("span.truncate").evaluate(el => ({ width: el.clientWidth, needed: el.scrollWidth }));
        assert(label.width >= label.needed, "The host name remains readable next to the guest count");
        await page.waitForFunction(() => {
          const strip = document.querySelector('[role="tablist"][aria-label="Terminal workspaces"]');
          const tab = strip.querySelector('[aria-selected="true"]').closest('[data-tab-slot]');
          return tab.getBoundingClientRect().right <= strip.getBoundingClientRect().right + 1;
        });
      }
      const badgeBounds = await badge.boundingBox();
      const actionBounds = await actions.boundingBox();
      assert(badgeBounds.x >= actionBounds.x && badgeBounds.x + badgeBounds.width <= actionBounds.x + actionBounds.width);
      await actions.click();
      assert.equal(await actions.getAttribute("aria-expanded"), "true");
      await capture(page, "share-presence-menu");
      await page.getByRole("menuitem", { name: "Share terminal" }).click();

      const guest = await context.newPage();
      await guest.route("**" + guestPath, async (route) => {
        if (route.request().resourceType() === "document")
          return route.fulfill({
            response: await context.request.get(
              new URL("shared-terminal.html", base).href,
            ),
          });
        return route.fulfill({
          json: {
            name: "Shared terminal",
            passwordRequired: !!sharePassword, permission,
            terminalTheme: host.terminalTheme,
            cols: 90,
            rows: 24,
          },
        });
      });
      await guest.route("**" + guestPath + "/join", (route) => {
        const request = route.request().postDataJSON();
        assert.equal(request.displayName, "Alex");
        if (sharePassword && !request.resumeToken) {
          if (request.password !== sharePassword) return route.fulfill({ status: 401, json: {detail: "Incorrect password."} });
        }
        return route.fulfill({
          json: { participantId: "person", clientToken: "ephemeral-test", resumeToken: "remembered-browser-session" },
        });
      });
      let inputs = 0;
      let inputText = "";
      let imageUploads = 0;
      const imagePath = "/tmp/.porthub-paste-fixture/image.png";
      await guest.route("**" + guestPath + "/image", route => {
        imageUploads++;
        assert.equal(route.request().headers().authorization, "Bearer ephemeral-test");
        assert.equal(route.request().headers()["content-type"], "image/png");
        assert.deepEqual(route.request().postDataBuffer(), Buffer.from([1, 2, 3]));
        return route.fulfill({ json: { path: imagePath } });
      });
      await guest.routeWebSocket("**" + guestPath + "/stream", (ws) => {
        guestStream = ws;
        ws.onMessage((m) => {
          if (typeof m !== "string" || !m.startsWith("{")) {
            inputs++;
            inputText += m.toString();
            return;
          }
          const message = JSON.parse(m);
          if (message.type === "update_viewport") {
            if (keyboardTest) acknowledgeLayout(ws, message);
            return;
          }
          if (message.type === "resize") {
            guestSizes++;
            assert(message.cols > 0 && message.rows > 0);
            ws.send(JSON.stringify({ type: "size", cols: message.cols, rows: message.rows }));
            return;
          }
          if (message.type === "release_viewport") return;
          assert.deepEqual(message, {
            type: "join",
            clientToken: "ephemeral-test",
          });
          ws.send(JSON.stringify({ type: "ready", cols: 90, rows: 24, viewportUpdates: true, participantId: "person" }));
          ws.send(Buffer.from("Live terminal output"));
        });
      });
      await guest.goto(guestUrl);
      await guest
        .getByRole("heading", { name: "Join shared terminal" })
        .waitFor();
      await guest.getByText(permission === "read" ? "View only" : "Full control", { exact: true }).waitFor();
      const guestGeometry = await guest.evaluate(() => ({
        height: document.querySelector("main").clientHeight,
        header: document.querySelector("header").offsetHeight,
      }));
      assert.deepEqual(guestGeometry, { height: 900, header: 48 });
      await capture(guest, "share-guest-landing");
      await guest.getByLabel("Display name").fill("Alex");
      if (sharePassword) {
        const password = guest.getByLabel("Password", {exact:true});
        await password.fill("wrong-password");
        await guest.getByRole("button", { name: "Join terminal" }).click();
        await guest.getByRole("alert").getByText("Incorrect password.").waitFor();
        await password.fill(customPassword);
        assert.equal(await password.getAttribute("type"), "password");
        await guest.getByRole("button", {name:"Show password", exact:true}).click();
        assert.equal(await password.getAttribute("type"), "text");
        assert.equal(await password.inputValue(), customPassword);
        await guest.getByRole("button", {name:"Hide password", exact:true}).click();
        await checkBorder(password);
        await capture(guest, "password-guest-input");
      }
      await guest.getByRole("button", { name: "Join terminal" }).click();
      await guest
        .locator(".xterm-rows")
        .getByText("Live terminal output")
        .waitFor();
      await guest.waitForTimeout(350);
      const beforeHover = guestSizes;
      await guest.locator(".xterm-screen").hover();
      await guest.waitForTimeout(350);
      assert.equal(guestSizes, beforeHover, "Hover never claims guest viewport dimensions");
      await guest.locator(".xterm-screen").click();
      await guest.waitForTimeout(100);
      assert(guestSizes > beforeHover, "Click claims dimensions, including for read-only viewers");
      await guest.keyboard.type("viewer");
      if (permission === "read") assert.equal(inputs, 0);
      else {
        await new Promise(resolve => setTimeout(resolve, 100));
        assert(inputs >= 6, "Control guest forwards typed characters into the terminal socket");
      }
      await guest.locator(".xterm-helper-textarea").evaluate(element => {
        const clipboardData = new DataTransfer();
        clipboardData.items.add(new File([new Uint8Array([1, 2, 3])], "image.png", { type: "image/png" }));
        element.dispatchEvent(new ClipboardEvent("paste", { clipboardData, bubbles: true, cancelable: true }));
      });
      if (permission === "control") {
        await guest.waitForTimeout(200);
        assert.equal(imageUploads, 1);
        await guest.getByRole("button", { name: "Actions", exact: true }).click();
        await pickImage(guest);
        for (let i = 0; i < 100 && inputText.split(imagePath).length < 3; i++) await guest.waitForTimeout(25);
        assert.equal(imageUploads, 2);
        assert.equal(inputText.split(imagePath).length - 1, 2, "Both clipboard and picker paste the staged image");
        assert(inputText.includes(imagePath), "Paste inserts the staged image reference into the shared terminal");
      } else {
        assert.equal(await guest.getByRole("button", { name: "Actions", exact: true }).count(), 0);
        assert.equal(await guest.locator('input[type="file"]').count(), 0);
        assert.equal(imageUploads, 0);
        assert.equal(inputs, 0);
      }
      if (width === 402) {
        keyboardTest = true;
        await checkKeyboardResize(guest, guestStream);
        keyboardTest = false;
      }
      await checkPresence(guest, guestStream, "person", capture);
      await checkDrops(guest, guestPath + "/files", () => inputText, permission === "control", capture, "ephemeral-test");
      assert.equal(
        await guest.evaluate(() => document.documentElement.scrollWidth),
        width,
      );
      const appearance = (p) => p.locator(".xterm-viewport").evaluate(el => ({ background: getComputedStyle(el).backgroundColor, font: getComputedStyle(el.closest(".xterm")).fontFamily }));
      assert.deepEqual(await appearance(guest), await appearance(page), "Guest uses the owner terminal palette and font");
      await capture(guest, "share-viewer");
      await dialog.getByRole("button", { name: "Revoke link" }).click();
      const confirmation = page.getByRole("dialog", { name: "Revoke link?", exact: true });
      await confirmation.getByRole("button", { name: "Cancel" }).click();
      assert(share, "Cancelling revocation keeps the link active");
      await dialog.getByRole("button", { name: "Revoke link" }).click();
      await capture(page, "share-revoke-confirmation");
      await confirmation.getByRole("button", { name: "Revoke link", exact: true }).click();
      await dialog.getByRole("button", { name: "Create link" }).waitFor();
      await guest.reload();
      await guest.locator(".xterm-rows").getByText("Live terminal output").waitFor();
      assert.equal(await guest.getByRole("button", { name: "Join terminal", exact: true }).count(), 0,
        "An authenticated browser tab resumes after refresh without another join prompt");
      await guestStream.close({ code: 1008, reason: "Revoked" });
      await guest.getByText("This sharing session has ended.").waitFor();
      await page.bringToFront();
      await dialog.locator(".mantine-Modal-close").click();
      virtualPresent = false;
      await page.getByRole("tab", { name: "All Hosts", exact: true }).click();
      await page.getByRole("button", { name: "Connect to miro-via-luna", exact: true }).waitFor({ state: "hidden" });
      await page.getByRole("button", { name: "Connect to Miro", exact: true }).waitFor();
      assert.equal(await page.getByRole("tab", { name: "Miro", exact: true }).count(), 1, "Catalog refresh preserves the open terminal");
      await context.close();
      console.log(
        "PASS guest input policy, presence and revoke", permission,
        width,
      );
    }
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
