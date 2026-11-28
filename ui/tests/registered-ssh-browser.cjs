const assert = require("node:assert/strict");
const { launchBrowser } = require("./browser.cjs");
(async () => {
  const browser = await launchBrowser();
  const { makeDemoData, handleDemoRequest } = await import(
    "../src/shared/demo/data.mjs"
  );
  try {
    for (const width of [1440, 402]) {
      const context = await browser.newContext({
        viewport: { width, height: 900 },
        serviceWorkers: "block",
        hasTouch: width === 402,
      });
      await context.addInitScript(() => {
        delete Object.getPrototypeOf(navigator).serviceWorker;
      });
      const page = await context.newPage(),
        state = makeDemoData(),
        sessions = [],
        errors = [],
        frames = [];
      const base = new URL(process.env.PORTHUB_TEST_UI_URL);
      assert(["localhost", "127.0.0.1"].includes(base.hostname));
      const machines = [
        {
          id: "machine1",
          name: "Luna",
          os: "linux",
          distro: "ubuntu",
          privateAddresses: ["luna.phub", "10.203.0.5"],
          publicAddresses: ["203.0.113.5"],
        },
      ];
      let inventoryResponse = "empty";
      let releaseInventory;
      const folders = [];
      const hosts = [
        {
          id: "miro",
          name: "Miro",
          host: "miro.example",
          port: 22,
          username: "operator",
          method: "key",
          jumpHosts: [],
        },
      ];
      let failFirstClose;
      let failFirstConnection;
      let trusted = false,
        saved = null,
        seq = 0;
      const streams = new Map();
      page.on("pageerror", (e) => errors.push(e.message));
      await page.routeWebSocket("**/api/ssh-sessions/*/stream", (socket) => {
        streams.set(new URL(socket.url()).pathname.split("/").at(-2), socket);
        socket.onMessage((m) => frames.push(m));
        socket.send(JSON.stringify({ type: "ready", truncated: false }));
        socket.send(Buffer.from("Restored prompt $ "));
      });
      await page.route("**/api/**", async (route) => {
        const req = route.request(),
          url = new URL(req.url()),
          path = url.pathname,
          method = req.method();
        let body,
          status = 200;
        if (path === "/api/ssh-sessions") {
          if (method === "GET") body = { sessions };
          else {
            const data = req.postDataJSON();
            if (failFirstConnection) {
              await failFirstConnection;
              failFirstConnection = null;
              return route.fulfill({
                status: 502,
                json: { detail: "SSH connection refused" },
              });
            }
            if (!trusted && !data.trustedFingerprint) {
              status = 409;
              body = {
                detail: {
                  code: "host_key_confirmation_required",
                  hostId: data.hostId,
                  host: "bastion.example",
                  hopIndex: 0,
                  algorithm: "ssh-ed25519",
                  fingerprint: "SHA256:example",
                },
              };
            } else {
              if (!trusted) {
                assert.equal(data.trustedHostId, data.hostId);
                assert.equal(data.trustedHopIndex, 0);
              }
              trusted = true;
              const host = hosts.find((h) => h.id === data.hostId);
              body = {
                id: "session-" + ++seq,
                hostId: host.id,
                name: host.name,
                username: "operator",
              };
              sessions.push(body);
            }
          }
        } else if (
          path.startsWith("/api/ssh-sessions/") &&
          method === "DELETE"
        ) {
          if (failFirstClose) {
            await failFirstClose;
            failFirstClose = null;
            return route.fulfill({
              status: 502,
              json: { detail: "Close failed" },
            });
          }
          sessions.splice(
            sessions.findIndex((s) => s.id === path.split("/").pop()),
            1,
          );
          status = 204;
        } else if (path === "/api/ssh-hosts" && method === "GET") {
          if (inventoryResponse === "delay")
            await new Promise((resolve) => {
              releaseInventory = resolve;
            });
          if (inventoryResponse === "error") {
            status = 503;
            body = { detail: "offline" };
          } else
            body = {
              hosts,
              machines: inventoryResponse === "empty" ? [] : machines,
              groups: folders,
            };
        } else if (path.startsWith("/api/ssh-groups")) {
          const id = path.split("/").pop();
          if (method === "POST") {
            body = { id: "lab", name: req.postDataJSON().name, hostCount: 0 };
            folders.push(body);
          } else if (method === "PATCH") {
            body = folders.find((f) => f.id === id);
            body.name = req.postDataJSON().name;
          } else {
            folders.splice(
              folders.findIndex((f) => f.id === id),
              1,
            );
            hosts.forEach((h) => {
              if (h.groupId === id) h.groupId = null;
            });
            status = 204;
          }
        } else if (path.endsWith("/group") && method === "PATCH") {
          hosts.find((h) => h.id === path.split("/").at(-2)).groupId =
            req.postDataJSON().groupId;
          status = 204;
        } else if (
          path.startsWith("/api/ssh-hosts") &&
          ["POST", "PUT"].includes(method)
        ) {
          saved = req.postDataJSON();
          const metadata = ({
            password,
            privateKey,
            passphrase,
            certificate,
            ...rest
          }) => rest;
          const id = method === "POST" ? "luna" : path.split("/").pop();
          body = {
            ...metadata(saved),
            id,
            jumpHosts: saved.jumpHosts.map(metadata),
          };
          const idx = hosts.findIndex((h) => h.id === id);
          if (idx >= 0) hosts.splice(idx, 1, body);
          else hosts.push(body);
        } else if (path.startsWith("/api/ssh-hosts/") && method === "DELETE") {
          hosts.splice(
            hosts.findIndex((h) => h.id === path.split("/").pop()),
            1,
          );
          status = 204;
        } else {
          try {
            body = handleDemoRequest(
              state,
              method.toLowerCase(),
              req.url(),
              req.postDataJSON() || {},
            );
          } catch {
            body = {};
          }
        }
        return route.fulfill({
          status,
          contentType: "application/json",
          body: status === 204 ? "" : JSON.stringify(body),
        });
      });
      const initialHosts = hosts.splice(0);
      await page.goto(base + "home?view=terminals");
      const surface = page.getByRole("region", {
        name: "Terminals",
        exact: true,
      });
      const catalog = surface.getByRole("tab", {
        name: "My machines",
        exact: true,
      });
      async function show() {
        await catalog.click();
      }
      assert.equal(await catalog.getAttribute("aria-selected"), "true");
      assert.equal(await surface.locator("aside").count(), 0);
      const capture = async (name) => {
        const dir = process.env.PORTHUB_TEST_SCREENSHOT_DIR;
        if (dir)
          await page.screenshot({
            path: dir + "/" + name + "-" + width + ".png",
            animations: "disabled",
          });
      };
      await surface
        .getByRole("heading", { name: "Connect your first host" })
        .waitFor();
      await capture("empty");
      await surface.getByRole("button", { name: "Add SSH host" }).click();
      await page
        .getByRole("dialog", { name: "Add host", exact: true })
        .waitFor();
      hosts.push(...initialHosts);
      await page.reload();
      await surface.getByRole("button", { name: "Connect to Miro" }).waitFor();
      await capture("catalog");
      await surface.getByRole("button", { name: "Connect to Miro" }).hover();
      await capture("catalog-hover");
      const search = surface.getByRole("searchbox", { name: "Search hosts" });
      await surface.getByRole("button", { name: "New group" }).click();
      await page.getByLabel("Group name").fill("Lab");
      await page.getByRole("button", { name: "Save group" }).click();
      const lab = surface.getByRole("button", { name: "Open group Lab" });
      await lab.waitFor();
      await capture("folders");
      if (width === 1440)
        await surface
          .getByRole("button", { name: "Connect to Miro" })
          .dragTo(lab);
      else {
        await surface
          .getByRole("button", { name: "Move Miro to group" })
          .click();
        await page
          .getByRole("dialog", { name: "Move Miro" })
          .getByRole("button", { name: "Lab", exact: true })
          .click();
      }
      await surface
        .getByRole("button", { name: "Connect to Miro" })
        .waitFor({ state: "hidden" });
      await lab.click();
      await surface.getByRole("button", { name: "Connect to Miro" }).waitFor();
      await capture("folder-breadcrumb");
      await surface
        .getByRole("button", { name: "All hosts", exact: true })
        .click();
      await page.reload();
      await lab.waitFor();
      await surface.getByRole("button", { name: "Edit group Lab" }).click();
      await page.getByLabel("Group name").fill("Servers");
      await page.getByRole("button", { name: "Save group" }).click();
      await surface.getByRole("button", { name: "Edit group Servers" }).click();
      await page.getByRole("button", { name: "Delete group" }).click();
      await page.getByRole("button", { name: "Confirm deletion" }).click();
      await surface.getByRole("button", { name: "Connect to Miro" }).waitFor();
      await search.fill("miro.example");
      await surface
        .getByRole("button", { name: "Connect to Miro", exact: true })
        .waitFor();
      await search.fill("");
      inventoryResponse = "delay";
      await surface
        .getByRole("button", { name: "Add host", exact: true })
        .click();
      const chooser = page.getByRole("dialog", {
        name: "Add host",
        exact: true,
      });
      const machineSearch = chooser.getByRole("searchbox", {
        name: "Search registered machines",
      });
      const suggestion = chooser.getByRole("button", {
        name: "Set up SSH for Luna",
        exact: true,
      });
      await chooser.getByText("Refreshing registered machines…").waitFor();
      await page.waitForFunction(
        () =>
          document.activeElement?.getAttribute("aria-label") ===
          "Search registered machines",
      );
      await page.keyboard.type("Luna");
      assert.equal(await machineSearch.inputValue(), "Luna");
      assert.equal(
        await chooser.getByText("No matching registered machines.").count(),
        0,
      );
      while (!releaseInventory) await new Promise((r) => setTimeout(r, 10));
      inventoryResponse = "fresh";
      releaseInventory();
      await suggestion.waitFor();
      await capture("chooser");
      assert.equal(
        await machineSearch.evaluate(
          (el) => getComputedStyle(el).borderTopWidth,
        ),
        "0px",
      );
      for (const term of ["LuNa", "10.203.0.5", "203.0.113.5"]) {
        await machineSearch.fill(term);
        await suggestion.waitFor();
      }
      await machineSearch.fill("unmatched");
      await chooser.getByText("No matching registered machines.").waitFor();
      await chooser
        .getByRole("button", { name: "Use a custom address" })
        .click();
      await page
        .getByRole("dialog", { name: "Add SSH host" })
        .getByLabel("Close SSH settings")
        .click();
      inventoryResponse = "error";
      await surface.getByRole("button", { name: "Add host" }).click();
      await chooser
        .getByText("Could not refresh registered machines.")
        .waitFor();
      await suggestion.waitFor();
      inventoryResponse = "fresh";
      await chooser.getByRole("button", { name: "Retry" }).click();
      await chooser
        .getByText("Could not refresh registered machines.")
        .waitFor({ state: "hidden" });
      await suggestion.click();
      const dialog = page.getByRole("dialog"),
        target = dialog.getByRole("group", { name: "Destination" });
      assert.equal(
        await dialog.getByLabel("Host name", { exact: true }).inputValue(),
        "Luna",
      );
      assert.equal(
        await target.getByLabel("Address", { exact: true }).inputValue(),
        "Luna · private · luna.phub",
      );
      assert.equal(
        await target.getByLabel("Port", { exact: true }).inputValue(),
        "22",
      );
      assert.equal(
        await target.getByLabel("Username", { exact: true }).inputValue(),
        "",
      );
      await target.getByLabel("Address", { exact: true }).click();
      await target.getByLabel("Address", { exact: true }).fill("Luna");
      await page
        .getByRole("option", {
          name: "Luna · private · luna.phub",
          exact: true,
        })
        .click();
      await capture("host-editor");
      await target.getByLabel("Username", { exact: true }).fill("operator");
      await target.getByLabel("Password", { exact: true }).fill("test-only");
      await dialog.getByLabel("Connection route").click();
      await page.getByRole("option", { name: "Via custom jump hosts" }).click();
      await dialog.getByLabel("Jump host", { exact: true }).click();
      await page.getByRole("option", { name: "Miro", exact: true }).click();
      const hop = dialog.getByRole("group", {
        name: "Jump host 1",
        exact: true,
      });
      await hop.getByLabel("Address", { exact: true }).fill("bastion.example");
      await hop.getByLabel("Username", { exact: true }).fill("jump");
      await hop.getByLabel("Password", { exact: true }).fill("hop-test");
      await dialog
        .getByRole("button", { name: "Add host", exact: true })
        .click();
      await dialog.waitFor({ state: "hidden" });
      assert.equal(await suggestion.count(), 0);
      await search.fill("203.0.113.5");
      await surface
        .getByRole("button", { name: "Connect to Luna", exact: true })
        .waitFor();
      await search.fill("");
      assert.equal(saved.host, "luna.phub");
      assert.equal(saved.jumpHostId, "miro");
      assert.equal(saved.machineId, "machine1");
      assert.equal(saved.jumpHosts[0].host, "bastion.example");
      assert.equal(saved.jumpHosts[0].password, "hop-test");
      const lunaConnect = surface.getByRole("button", {
        name: "Connect to Luna",
        exact: true,
      });
      let releaseConnection;
      failFirstConnection = new Promise((resolve) => {
        releaseConnection = resolve;
      });
      await lunaConnect.click();
      await lunaConnect.getByText("Connecting…").waitFor();
      assert.equal(await lunaConnect.getAttribute("aria-busy"), "true");
      assert.equal(
        await surface
          .getByRole("button", { name: "Connect to Miro" })
          .isDisabled(),
        true,
      );
      assert.equal(
        await surface.getByRole("tab", { name: "Luna", exact: true }).count(),
        0,
      );
      releaseConnection();
      await surface
        .getByRole("alert")
        .getByText("SSH connection refused")
        .waitFor();
      assert.equal(await lunaConnect.isEnabled(), true);
      assert.equal(await lunaConnect.getAttribute("aria-busy"), "false");
      await surface
        .getByRole("button", { name: "Connect to Luna", exact: true })
        .click();
      await page.getByRole("button", { name: "Trust and connect" }).click();
      await surface.getByRole("tab", { name: "Luna" }).waitFor();
      if (width === 1440) {
        await page.waitForFunction(() =>
          document.activeElement?.classList.contains("xterm-helper-textarea"),
        );
      } else {
        await surface.locator(".xterm-screen").first().tap();
      }
      await surface
        .getByRole("tab", { name: "Luna", exact: true })
        .locator("[data-stream-ready]")
        .waitFor();
      await capture("single-terminal");
      await page.keyboard.type("echo hello");
      assert(
        frames.some((m) => Buffer.isBuffer(m)),
        "terminal input reaches the SSH websocket as bytes",
      );
      await show();
      await surface
        .getByRole("button", { name: "Connect to Miro", exact: true })
        .click();
      const tab1 = surface.getByRole("tab", { name: "Luna", exact: true }),
        tab2 = surface.getByRole("tab", { name: "Miro", exact: true });
      await tab2.waitFor();
      await tab2.focus();
      await page.keyboard.press("F2");
      const rename = page.getByRole("dialog", { name: "Rename tab" });
      await rename.getByLabel("Title").fill("Temporary");
      await page.keyboard.press("Escape");
      await tab2.waitFor();
      if (width === 1440) await tab2.click({ button: "right" });
      else {
        await tab2.evaluate((el) =>
          el.scrollIntoView({ inline: "center", block: "nearest" }),
        );
        const box = await tab2.locator("span.truncate").boundingBox();
        const dev = await context.newCDPSession(page);
        await dev.send("Input.dispatchTouchEvent", {
          type: "touchStart",
          touchPoints: [
            { x: box.x + box.width / 2, y: box.y + box.height / 2 },
          ],
        });
        await page.getByRole("menu", { name: "Tab actions" }).waitFor();
        await dev.send("Input.dispatchTouchEvent", {
          type: "touchEnd",
          touchPoints: [],
        });
        await dev.detach();
      }
      await capture("tab-actions");
      await page.getByRole("menuitem", { name: "Rename" }).click();
      await rename.getByLabel("Title").fill("Build watch");
      await rename.getByRole("button", { name: "Save title" }).click();
      const renamedTab = surface.getByRole("tab", {
        name: "Build watch",
        exact: true,
      });
      async function touchMergeIntoPane(source, targetTab, paneName) {
        await targetTab.click();
        const handle = source.locator('[aria-hidden="true"]').first();
        await handle.evaluate((el) =>
          el.scrollIntoView({ block: "nearest", inline: "end" }),
        );
        const from = await handle.boundingBox();
        const dest = await surface
          .getByRole("region", { name: paneName, exact: true })
          .boundingBox();
        const cdp = await context.newCDPSession(page);
        for (const [type, coords] of [
          [
            "touchStart",
            { x: from.x + from.width / 2, y: from.y + from.height / 2 },
          ],
          ["touchMove", { x: dest.x + dest.width * 0.75, y: dest.y + 100 }],
          ["touchEnd", null],
        ]) {
          await cdp.send("Input.dispatchTouchEvent", {
            type,
            touchPoints: coords ? [coords] : [],
          });
        }
        await cdp.detach();
      }
      if (width === 1440) {
        await renamedTab.focus();
        await page.keyboard.press("Alt+ArrowLeft");
        assert.equal(
          await surface.getByRole("tab").nth(1).textContent(),
          "Build watch",
        );
        await renamedTab.dragTo(catalog);
        assert.equal(await catalog.getAttribute("draggable"), null);
        assert.equal(await surface.getByRole("tab").count(), 3);
        const bounds = await tab1.boundingBox();
        await renamedTab.dragTo(tab1, {
          targetPosition: { x: bounds.width - 3, y: bounds.height / 2 },
        });
        assert.equal(
          await surface.getByRole("tab").nth(1).textContent(),
          "Luna",
        );
        await tab1.click();
        const pane = surface.getByRole("region", {
          name: "Luna terminal",
          exact: true,
        });
        const box = await pane.boundingBox(),
          from = await renamedTab.boundingBox();
        await page.mouse.move(from.x + 12, from.y + 12);
        await page.mouse.down();
        await page.mouse.move(box.x + box.width * 0.8, box.y + 60, {
          steps: 16,
        });
        await page.mouse.move(box.x + box.width * 0.81, box.y + 62);
        await pane.locator('[data-drop-side="right"]').waitFor();
        await capture("pane-drop");
        await page.mouse.up();
      } else {
        await touchMergeIntoPane(renamedTab, tab1, "Luna terminal");
      }
      if (width === 1440) await surface.getByRole("separator").waitFor();
      else await surface.getByLabel("Workspace panes").waitFor();
      if (width === 1440)
        await surface.getByRole("tab", { name: /Luna \+1/ }).dblclick();
      else {
        await surface.getByRole("tab", { name: /Luna \+1/ }).focus();
        await page.keyboard.press("F2");
      }
      const workspaceName = page
        .getByRole("dialog", { name: "Rename workspace" })
        .getByLabel("Title");
      await workspaceName.fill("  Production logs  ");
      await workspaceName.press("Enter");
      await surface
        .getByRole("tab", { name: "Production logs", exact: true })
        .waitFor();
      if (process.env.PORTHUB_TEST_SCREENSHOT_DIR)
        await page.screenshot({
          path:
            process.env.PORTHUB_TEST_SCREENSHOT_DIR +
            "/registered-ssh-" +
            width +
            ".png",
        });
      if (width === 1440) {
        await surface.getByRole("separator").focus();
        await page.keyboard.press("ArrowLeft");
        await surface.getByRole("button", { name: "Focus view" }).click();
        assert.equal(await surface.locator(".xterm").count(), 1);
      } else {
        const switcher = surface.getByLabel("Workspace panes");
        await switcher
          .getByRole("button", { name: "Luna", exact: true })
          .click();
        assert.equal(await surface.locator(".xterm:visible").count(), 1);
        await switcher
          .getByRole("button", { name: "Miro", exact: true })
          .click();
      }
      await page.reload();
      await surface
        .getByRole("tab", { name: "Production logs", exact: true })
        .waitFor();
      assert.equal(seq, 2);
      if (width === 1440)
        await surface.getByRole("button", { name: "Split view" }).click();
      if (width === 1440)
        await surface
          .getByLabel("Drag Miro pane")
          .dragTo(surface.getByRole("button", { name: "New tab from pane" }));
      else {
        await surface
          .getByRole("button", { name: "Move Miro to separate tab" })
          .waitFor();
        const handle = await surface.getByLabel("Drag Miro pane").boundingBox();
        const zone = surface.getByRole("button", { name: "New tab from pane" });
        await zone.scrollIntoViewIfNeeded();
        const target = await zone.boundingBox();
        const touch = await context.newCDPSession(page);
        for (const [type, box] of [
          ["touchStart", handle],
          ["touchMove", target],
          ["touchEnd", null],
        ]) {
          await touch.send("Input.dispatchTouchEvent", {
            type,
            touchPoints: box
              ? [{ x: box.x + box.width / 2, y: box.y + box.height / 2 }]
              : [],
          });
        }
        await touch.detach();
      }
      await renamedTab.waitFor();
      await surface.getByRole("button", { name: "Close Miro session" }).click();
      await capture("close-dialog");
      let releaseClose;
      failFirstClose = new Promise((resolve) => {
        releaseClose = resolve;
      });
      await page
        .getByRole("button", { name: "End session", exact: true })
        .click();
      assert.equal(
        await page.getByRole("button", { name: "Ending…" }).isDisabled(),
        true,
      );
      await page.keyboard.press("Escape");
      await page
        .getByRole("dialog", { name: "Close terminal session?" })
        .waitFor();
      releaseClose();
      await page.getByRole("alert").getByText("Close failed").waitFor();
      await page
        .getByRole("button", { name: "End session", exact: true })
        .click();
      await surface
        .getByRole("button", { name: "Close Luna session" })
        .waitFor();
      assert.equal(sessions.length, 1);
      assert(
        frames.some(
          (m) => typeof m === "string" && JSON.parse(m).type === "resize",
        ),
      );
      await show();
      await page.reload();
      await surface
        .getByRole("button", { name: "Connect to Luna", exact: true })
        .waitFor();
      assert.equal(await catalog.getAttribute("aria-selected"), "true");
      assert.equal(seq, 2);
      assert.equal(sessions.length, 1);
      await surface.getByLabel("Edit Luna").click();
      assert.equal(
        await target.getByLabel("Password", { exact: true }).inputValue(),
        "",
      );
      await dialog.getByLabel("Connection route").click();
      await page.getByRole("option", { name: "Via a saved SSH host" }).click();
      await dialog.getByLabel("Jump host", { exact: true }).click();
      await page.getByRole("option", { name: "Miro", exact: true }).click();
      await dialog.getByRole("button", { name: "Save host" }).click();
      await dialog.waitFor({ state: "hidden" });
      assert.equal(saved.jumpHostId, "miro");
      assert.equal(saved.password, undefined);
      await surface.getByLabel("Edit Luna").click();
      await dialog.getByRole("button", { name: "Remove host" }).click();
      await dialog.getByRole("button", { name: "Confirm removal" }).click();
      await dialog.waitFor({ state: "hidden" });
      assert.equal(hosts.length, 1);
      const live = sessions[0].id;
      await surface
        .getByRole("tab", { name: "Production logs", exact: true })
        .click();
      await surface.locator(".xterm-screen").first().waitFor();
      await streams
        .get(live)
        .close({ code: 1011, reason: "temporary network interruption" });
      await surface
        .getByText("Connection interrupted. Reconnecting…")
        .waitFor();
      await surface
        .getByText("Connection interrupted. Reconnecting…")
        .waitFor({ state: "hidden" });
      await show();
      await surface
        .getByRole("button", { name: "Connect to Miro", exact: true })
        .click();
      const extra = surface.getByRole("tab", { name: "Miro", exact: true });
      const existing = surface.getByRole("tab", {
        name: "Production logs",
        exact: true,
      });
      if (width === 402)
        await touchMergeIntoPane(extra, existing, "Luna terminal");
      else await extra.dragTo(existing);
      if (width === 1440) await surface.getByRole("separator").waitFor();
      else await surface.getByLabel("Workspace panes").waitFor();
      const ending = sessions.pop().id;
      await streams
        .get(ending)
        .close({ code: 1000, reason: "SSH session ended" });
      await surface.getByRole("separator").waitFor({ state: "hidden" });
      assert.equal(await surface.getByRole("tab").count(), 2);
      sessions.pop();
      await streams
        .get(live)
        .close({ code: 1000, reason: "SSH session ended" });
      await surface
        .getByRole("button", { name: "Connect to Miro", exact: true })
        .waitFor();
      assert.equal(await surface.getByRole("tab").count(), 1);
      const connectMiro = surface.getByRole("button", {
        name: "Connect to Miro",
        exact: true,
      });
      await connectMiro.click();
      await surface.getByRole("tab", { name: "Miro", exact: true }).waitFor();
      const firstMiro = surface.getByRole("tab", { name: "Miro", exact: true });
      await firstMiro.focus();
      await page.keyboard.press("Shift+F10");
      await page
        .getByRole("menuitem", { name: "Duplicate", exact: true })
        .click();
      const second = surface.getByRole("tab", {
        name: "Miro (2)",
        exact: true,
      });
      await second.waitFor();
      await second.focus();
      await page.keyboard.press("Alt+ArrowLeft");
      assert.equal(
        await surface.getByRole("tab").nth(1).textContent(),
        "Miro (2)",
      );
      await page.reload();
      await second.waitFor();
      await surface
        .getByRole("tab", { name: "Miro (1)", exact: true })
        .waitFor();
      await capture("duplicate-sessions");
      assert.deepEqual(errors, []);
      await context.close();
      console.log(
        "PASS saved host CRUD, inline/saved jumps, per-hop trust, tab grouping, pane resize, refresh and explicit close at " +
          width,
      );
    }
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
