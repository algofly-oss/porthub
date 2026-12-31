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
      let tmuxAttached = true;
      let tmuxChecks = 0;
      let forgetGate;
      let inventoryResponse = "empty";
      let releaseInventory;
      let draftProbes = 0,
        profileWrites = 0,
        tmuxWrites = 0;
      const standalone = {
        id: "condor",
        name: "Condor",
        privateAddresses: ["condor.phub"],
        publicAddresses: [],
      };
      const virtual = {
        id: "virtual-edge",
        kind: "virtual_host",
        name: "Edge box",
        privateAddresses: ["otsi-intel-edge-box.phub", "10.203.0.42"],
        publicAddresses: [],
      };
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
      let failFirstClose,
        deleteRequests = 0;
      let slowSessions,
        failInventoryOnce = false;
      let failFirstConnection;
      const requests = [];
      let trusted = false,
        saved = null,
        seq = 0;
      const streams = new Map();
      let openedStreams = 0;
      page.on("pageerror", (e) => errors.push(e.message));
      await page.routeWebSocket("**/api/ssh-sessions/*/stream", (socket) => {
        openedStreams++;
        streams.set(new URL(socket.url()).pathname.split("/").at(-2), socket);
        socket.onMessage((m) => frames.push(m));
        socket.send(JSON.stringify({ type: "ready", truncated: true }));
        socket.send(Buffer.from("Restored prompt $ "));
      });
      await page.route("**/api/**", async (route) => {
        const req = route.request(),
          url = new URL(req.url()),
          path = url.pathname,
          method = req.method();
        let body,
          status = 200;
        if (path === "/api/ssh-hosts/test") {
          assert.equal(req.postDataJSON().profile.resumeTmux, undefined);
          const { profile, confirmations } = req.postDataJSON();
          assert.equal(saved, null);
          assert.equal(profile.host, "luna.phub");
          draftProbes++;
          if (draftProbes === 1) {
            status = 403;
            body = { detail: "Authentication failed." };
          } else if (!confirmations?.length) {
            status = 409;
            body = {
              detail: {
                code: "host_key_confirmation_required",
                position: 0,
                host: "bastion.example",
                port: 22,
                machineId: null,
                previousFingerprint: null,
                fingerprint: "SHA256:probe",
                algorithm: "ssh-ed25519",
              },
            };
          } else {
            assert.equal(confirmations[0].fingerprint, "SHA256:probe");
            body = { ok: true };
          }
        } else if (path === "/api/auth/preferences" && method === "PATCH") {
          assert(
            ["ubuntu", "light"].includes(req.postDataJSON().terminal_theme),
          );
          body = {
            nav_collapsed: false,
            terminal_theme: req.postDataJSON().terminal_theme,
          };
        } else if (path === "/api/ssh-sessions") {
          if (method === "GET") {
            if (failInventoryOnce) {
              failInventoryOnce = false;
              return route.fulfill({
                status: 502,
                json: { detail: "Session inventory unavailable" },
              });
            }
            if (slowSessions) await slowSessions;
            body = { sessions };
          } else {
            const data = req.postDataJSON();
            requests.push(data.requestId);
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
                  previousFingerprint: null,
                  fingerprint: "SHA256:example",
                },
              };
            } else if (
              !trusted &&
              data.trustedFingerprint === "SHA256:example"
            ) {
              status = 409;
              body = {
                detail: {
                  code: "host_key_confirmation_required",
                  hostId: data.hostId,
                  host: "luna.phub",
                  hopIndex: null,
                  algorithm: "ssh-ed25519",
                  fingerprint: "SHA256:changed",
                  previousFingerprint: "SHA256:old",
                },
              };
            } else {
              if (!trusted) {
                assert.equal(data.trustedHostId, data.hostId);
                assert.equal(data.trustedHopIndex, null);
              }
              trusted = true;
              const host = hosts.find((h) => h.id === data.hostId);
              body = {
                id: "session-" + ++seq,
                hostId: host.id,
                workspaceId: data.workspaceId,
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
          deleteRequests++;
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
        } else if (path === "/api/inventory/status") {
          assert(!url.searchParams.get("ids").split(",").includes(virtual.id));
          body = {
            data: [
              { _id: "condor", connection_status: "online", is_active: true },
              {
                _id: "machine1",
                connection_status: "offline",
                last_seen_at: new Date(Date.now() - 125 * 60000)
                  .toISOString()
                  .slice(0, -1),
              },
            ].filter((row) =>
              url.searchParams.get("ids").split(",").includes(row._id),
            ),
          };
        } else if (path === "/api/groups/list") {
          body = {
            data: hosts.length ? [{ _id: "site", name: "Datacenter" }] : [],
          };
        } else if (
          path === "/api/inventory/machines" &&
          url.searchParams.get("options") === "true"
        ) {
          body = {
            data: [
              { _id: "condor", group_ids: ["site"] },
              ...(url.searchParams.get("agents_only") === "true"
                ? []
                : [{ _id: virtual.id, group_ids: ["site"] }]),
              { _id: "machine1", group_ids: ["site"] },
            ],
            pagination: { pages: 1 },
          };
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
              machines:
                inventoryResponse === "empty"
                  ? hosts.length
                    ? [standalone, virtual]
                    : []
                  : [standalone, virtual, ...machines],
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
        } else if (path.endsWith("/credentials") && method === "DELETE") {
          if (forgetGate) {
            await forgetGate;
            forgetGate = null;
            return route.fulfill({
              status: 503,
              json: { detail: "Could not clear saved credentials" },
            });
          }
          const host = hosts.find((h) => h.id === path.split("/").at(-2));
          Object.assign(host, { username: "", hasCredentials: false });
          body = host;
        } else if (path.startsWith("/api/ssh-sessions/") && path.endsWith("/tmux") && method === "GET") {
          tmuxChecks++;
          body = {active: tmuxAttached};
        } else if (path.endsWith("/tmux") && method === "PATCH") {
          const update = req.postDataJSON();
          assert.deepEqual(Object.keys(update), ["resumeTmux"]);
          hosts.find((h) => h.id === path.split("/").at(-2)).resumeTmux =
            update.resumeTmux;
          tmuxWrites++;
          body = update;
        } else if (path.endsWith("/theme") && method === "PATCH") {
          const input = req.postDataJSON();
          assert.deepEqual(Object.keys(input), ["terminalTheme"]);
          hosts.find((h) => h.id === path.split("/").at(-2)).terminalTheme =
            input.terminalTheme;
          body = { terminalTheme: input.terminalTheme };
        } else if (path.endsWith("/group") && method === "PATCH") {
          const target = decodeURIComponent(path.split("/").at(-2));
          const card = target === "registered:condor" ? standalone : hosts.find(h => h.id === target);
          card.groupId = req.postDataJSON().groupId;
          status = 204;
        } else if (
          path.startsWith("/api/ssh-hosts") &&
          ["POST", "PUT"].includes(method)
        ) {
          profileWrites++;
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
            hasCredentials: true,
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
        name: "All Hosts",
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
      for (const focused of [false, true]) {
        if (focused) await search.focus();
        else await search.blur();
        const paint = await search.evaluate((el) => {
          const s = getComputedStyle(el);
          return {
            borders: [
              s.borderTopWidth,
              s.borderRightWidth,
              s.borderBottomWidth,
              s.borderLeftWidth,
            ],
            outline: s.outlineStyle,
            outlineColor: s.outlineColor,
            outlineWidth: s.outlineWidth,
            shadow: s.boxShadow,
          };
        });
        assert.deepEqual(paint.borders, ["0px", "0px", "0px", "0px"]);
        assert(
          paint.outline === "none" ||
            paint.outlineWidth === "0px" ||
            paint.outlineColor === "rgba(0, 0, 0, 0)",
          JSON.stringify(paint),
        );
        assert(
          paint.shadow === "none" ||
            !paint.shadow
              .replaceAll("rgba(0, 0, 0, 0)", "")
              .replaceAll("0px", "")
              .replaceAll(",", "")
              .trim(),
        );
      }
      await surface
        .getByRole("button", { name: "Open machine group Datacenter" })
        .click();
      await surface.getByRole("img", { name: "Agent online" }).waitFor();
      const virtualCard = surface.getByRole("button", {
        name: "Set up SSH for Edge box",
      });
      await virtualCard.waitFor();
      assert.equal(
        await virtualCard
          .getByRole("img", { name: /Agent online|Offline/ })
          .count(),
        0,
      );
      await virtualCard.click();
      const virtualEditor = page.getByRole("dialog", { name: "Add SSH host" });
      assert.equal(
        await virtualEditor
          .getByLabel("Host name", { exact: true })
          .inputValue(),
        virtual.name,
      );
      assert.equal(
        await virtualEditor.getByLabel("Address", { exact: true }).inputValue(),
        `${virtual.name} · private · ${virtual.privateAddresses[0]}`,
      );
      await virtualEditor.getByLabel("Close SSH settings").click();
      await surface
        .getByRole("button", { name: "Set up SSH for Condor" })
        .click();
      await page
        .getByRole("dialog", { name: "Add SSH host" })
        .getByLabel("Close SSH settings")
        .click();
      await surface
        .getByRole("button", { name: "All Hosts", exact: true })
        .click();
      await surface.getByRole("button", { name: "Host actions" }).click();
      await page.getByRole("menuitem", { name: "New group" }).click();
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
      await lab.getByText("1 host").waitFor();
      const condor = surface.getByRole("button", { name: "Set up SSH for Condor" });
      if (width === 1440) {
        await condor.dragTo(lab);
      } else {
        await surface.getByRole("button", { name: "Move Condor to group" }).click();
        await page.getByRole("dialog", { name: "Move Condor" }).getByRole("button", { name: "Lab", exact: true }).click();
      }
      await lab.getByText("2 hosts").waitFor();
      await page.reload();
      await lab.getByText("2 hosts").waitFor();
      await lab.click();
      await condor.waitFor();
      await surface.getByRole("button", { name: "Connect to Miro" }).waitFor();
      await surface.getByRole("button", { name: "Move Condor to group" }).click();
      await page.getByRole("dialog", { name: "Move Condor" }).getByRole("button", { name: "All Hosts", exact: true }).click();
      await condor.waitFor({ state: "hidden" });
      await capture("folder-breadcrumb");
      await surface
        .getByRole("button", { name: "All Hosts", exact: true })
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
        .getByRole("button", { name: "New terminal", exact: true })
        .click();
      const chooser = page.getByRole("dialog", {
        name: "Add host",
        exact: true,
      });
      const machineSearch = chooser.getByRole("combobox", {
        name: "Search registered machines",
      });
      const suggestion = chooser.getByRole("option", {
        name: "Luna",
        exact: true,
      });
      await page.waitForFunction(
        () =>
          document.activeElement?.getAttribute("aria-label") ===
          "Search registered machines",
      );
      await page.keyboard.type("Luna");
      await chooser.getByText("Refreshing registered machines…").waitFor();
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
      await chooser.getByLabel("Close host picker").click();
      await surface.getByLabel("Host actions").click();
      await page
        .getByRole("menuitem", { name: "Use a custom address" })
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
      await machineSearch.fill("Luna");
      assert.equal(await suggestion.getAttribute("aria-selected"), "true");
      await machineSearch.press("Enter");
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
      await hop.getByLabel("Authentication").click();
      await page
        .getByRole("option", {
          name: "Private key (.pem / OpenSSH)",
          exact: true,
        })
        .click();
      const keyFile = hop.getByLabel("Private key file");
      const testKey =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZQ==\n-----END OPENSSH PRIVATE KEY-----\n";
      await keyFile.setInputFiles({
        name: "example.pem",
        mimeType: "text/plain",
        buffer: Buffer.from(testKey),
      });
      await hop.getByText("example.pem").waitFor();
      assert.equal(
        await hop.getByLabel("Private key", { exact: true }).inputValue(),
        testKey,
      );
      await keyFile.setInputFiles({
        name: "bad.pem",
        mimeType: "text/plain",
        buffer: Buffer.from("invalid"),
      });
      await hop
        .getByText("Choose a PEM or OpenSSH private key file.")
        .waitFor();
      assert.equal(
        await hop.getByLabel("Private key", { exact: true }).inputValue(),
        testKey,
      );
      await hop.getByLabel("Authentication").click();
      await page.getByRole("option", { name: "Password", exact: true }).click();
      await hop.getByLabel("Password", { exact: true }).fill("hop-test");
      const probe = dialog.getByRole("button", { name: "Test connection" });
      await probe.click();
      await dialog.getByText("Authentication failed.").waitFor();
      await hop.getByLabel("Password", { exact: true }).fill("hop-updated");
      await dialog
        .getByText("Authentication failed.")
        .waitFor({ state: "hidden" });
      await probe.click();

      await dialog.getByText("Connection successful.").waitFor();
      const resumeToggle = dialog.getByRole("switch", {
        name: "Resume last tmux session",
      });
      assert(await resumeToggle.isChecked());
      assert.equal(draftProbes, 3);
      assert.equal(hosts.length, 1);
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
      const offline = surface.getByRole("img", {
        name: "Offline · Last seen 2h ago",
      });
      await offline.waitFor();
      assert.equal(await offline.evaluate((el) => el.textContent), "");
      await offline.hover();
      await page
        .getByRole("tooltip", { name: "Offline · Last seen 2h ago" })
        .waitFor();
      await capture("offline-tooltip");
      await page.mouse.move(0, 0);
      assert.equal(saved.resumeTmux, true);
      assert.equal(saved.host, "luna.phub");
      assert.equal(saved.jumpHostId, "miro");
      assert.equal(saved.machineId, "machine1");
      assert.equal(saved.jumpHosts[0].host, "bastion.example");
      assert.equal(saved.jumpHosts[0].password, "hop-updated");
      const lunaConnect = surface.getByRole("button", {
        name: "Connect to Luna",
        exact: true,
      });
      let releaseConnection;
      failFirstConnection = new Promise((resolve) => {
        releaseConnection = resolve;
      });
      await surface.getByLabel("New terminal", { exact: true }).click();
      await machineSearch.fill("lun");
      await machineSearch.press("Enter");
      await chooser.waitFor({ state: "hidden" });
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
      await surface.getByText(/Could not reach Luna. Retrying/).waitFor();
      await page
        .getByText("The previously trusted host key has changed.")
        .waitFor();
      assert.equal(requests[0], requests[1], "retry reuses the request ID");
      await page.getByRole("button", { name: "Trust and connect" }).click();
      await surface.getByRole("tab", { name: "Luna" }).waitFor();
      if (width === 1440) {
        await page.waitForFunction(() =>
          document.activeElement?.classList.contains("xterm-helper-textarea"),
        );
      } else {
        await surface.locator(".xterm-screen").first().tap();
      }
      async function waitForTabStream(tab) {
        const id = await tab.getAttribute("data-ssh-group");
        await surface
          .locator(`[data-ssh-pane="${id}"][data-stream-state="ready"]`)
          .waitFor({ state: "attached" });
      }
      await waitForTabStream(
        surface.getByRole("tab", { name: "Luna", exact: true }),
      );
      const initialWidths = await surface
        .getByRole("tablist")
        .evaluate((el) =>
          [
            el.querySelector('[role="tab"]'),
            el.querySelector("[data-tab-slot]"),
          ].map((tab) => tab.getBoundingClientRect().width),
        );
      assert(initialWidths[0] < initialWidths[1], "All Hosts leaves room for the SSH title");
      if (width === 402) assert(initialWidths[0] <= 44, "compact catalog button on phones");
      await capture("single-terminal");
      const streamCount = openedStreams;
      const originalTerminal = await surface.locator(".xterm").elementHandle();
      async function navigate(label) {
        if (
          width === 402 &&
          !(await page
            .getByRole("button", { name: label, exact: true })
            .isVisible())
        )
          await page.getByRole("button", { name: "More navigation" }).click();
        await page.locator(`button[aria-label="${label}"]:visible`).click();
      }
      await navigate("Screenshots");
      await surface.waitFor({ state: "hidden" });
      streams.get(sessions[0].id).send(Buffer.from("background output"));
      assert(
        await originalTerminal.evaluate(
          (el) => el.isConnected && !el.contains(document.activeElement),
        ),
      );
      await navigate("Terminals");
      await surface.getByRole("tab", { name: "Luna", exact: true }).waitFor();
      assert(
        await originalTerminal.evaluate(
          (el) => el === document.querySelector(".xterm"),
        ),
      );
      await surface
        .locator(".xterm-rows")
        .getByText(/background output/)
        .first()
        .waitFor();
      assert.equal(openedStreams, streamCount);
      await show();
      const firstHost = surface
        .locator(
          "button[aria-label^='Connect to '],button[aria-label^='Set up SSH for ']",
        )
        .first();
      assert.equal(
        await firstHost.getAttribute("aria-label"),
        "Connect to Luna",
      );
      await surface.getByLabel("Terminal settings").click();
      const themes = page.getByRole("dialog", { name: "Terminal settings" });
      const themeSearch = themes.getByRole("searchbox", {
        name: "Search themes",
      });
      await themeSearch.fill("kanagawa");
      await themes
        .getByRole("button", { name: /Kanagawa/ })
        .first()
        .waitFor();
      await themeSearch.fill("nonexistent-theme");
      await themes.getByText("No matching themes.").waitFor();
      await themeSearch.fill("ubu");
      await themes.getByRole("button", { name: /Ubuntu Native/ }).click();
      await themeSearch.fill("");
      const themeButton = await themes
        .getByRole("button", { name: /Ubuntu Native/ })
        .boundingBox();
      assert(themeButton.height >= (width < 640 ? 44 : 36));
      await capture("theme-settings");
      await themes.getByRole("button", { name: "Save theme" }).click();
      await themes.waitFor({ state: "hidden" });
      await surface.getByRole("tab", { name: "Luna", exact: true }).click();
      assert.equal(
        await surface
          .locator("[data-terminal-surface]")
          .evaluate((el) => getComputedStyle(el).backgroundColor),
        "rgb(48, 10, 36)",
      );
      assert.equal(openedStreams, streamCount);
      assert.equal(
        await surface.getByText("Earlier output was truncated.").count(),
        0,
      );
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
      await waitForTabStream(tab2);
      const streamsBeforeTheme = openedStreams;
      const writesBeforeToggle = profileWrites;
      for (const expected of [false, true]) {
        await show();
        await surface.getByLabel("Edit Miro").click();
        const editor = page.getByRole("dialog", { name: "Edit SSH host" });
        await editor
          .getByText("Resume last tmux session", { exact: true })
          .click();
        await editor.getByRole("button", { name: "Save host" }).click();
        await editor.waitFor({ state: "hidden" });
        assert.equal(
          hosts.find((host) => host.id === "miro").resumeTmux,
          expected,
        );
      }
      assert.equal(tmuxWrites, 2);
      assert.equal(profileWrites, writesBeforeToggle);
      assert.equal(openedStreams, streamsBeforeTheme);
      async function setHostPalette(value) {
        await show();
        await surface.getByLabel("Edit Miro").click();
        const editor = page.getByRole("dialog", {
          name: "Edit SSH host",
          exact: true,
        });
        await editor
          .getByLabel("Host name", { exact: true })
          .fill("Unsaved host draft");
        await editor
          .getByRole("button", { name: "Choose host terminal theme" })
          .click();
        const chooser = page.getByRole("dialog", {
          name: "Host terminal theme",
          exact: true,
        });
        assert.equal(await page.getByRole("dialog").count(), 1);
        if (value) {
          await chooser
            .getByRole("searchbox", { name: "Search themes" })
            .press("Escape");
          assert.equal(
            await editor.getByLabel("Host name", { exact: true }).inputValue(),
            "Unsaved host draft",
          );
          await page.waitForFunction(
            () =>
              document.activeElement?.getAttribute("aria-label") ===
              "Choose host terminal theme",
          );
          await editor
            .getByRole("button", { name: "Choose host terminal theme" })
            .click();
          await chooser
            .getByRole("button", { name: "Back", exact: true })
            .click();
          await editor
            .getByRole("button", { name: "Choose host terminal theme" })
            .click();
        }
        if (value) {
          await chooser
            .getByRole("searchbox", { name: "Search themes" })
            .fill(value);
          await chooser
            .getByRole("button", { name: value, exact: true })
            .click();
        } else {
          await chooser
            .getByRole("button", { name: /Reset to account default/ })
            .click();
        }
        if (value) {
          await chooser
            .getByRole("searchbox", { name: "Search themes" })
            .fill("");
          await capture("host-theme-selected");
        }
        await chooser.getByRole("button", { name: "Save theme" }).click();
        await chooser.waitFor({ state: "hidden" });
        await editor.getByLabel("Close SSH settings").click();
      }
      const backgrounds = () =>
        surface
          .locator("[data-terminal-surface]")
          .evaluateAll((nodes) =>
            nodes.map((el) => getComputedStyle(el).backgroundColor),
          );
      await setHostPalette("Dracula");
      assert.deepEqual(
        (await backgrounds()).sort(),
        ["rgb(40, 42, 54)", "rgb(48, 10, 36)"].sort(),
      );
      await surface.getByRole("button", { name: "Terminal settings" }).click();
      await themes
        .getByRole("searchbox", { name: "Search themes" })
        .fill("Light");
      await themes.getByRole("button", { name: "Light", exact: true }).click();
      await themes.getByRole("button", { name: "Save theme" }).click();
      await themes.waitFor({ state: "hidden" });
      assert.deepEqual(
        (await backgrounds()).sort(),
        ["rgb(40, 42, 54)", "rgb(250, 250, 250)"].sort(),
      );
      await setHostPalette(null);
      assert.deepEqual(await backgrounds(), [
        "rgb(250, 250, 250)",
        "rgb(250, 250, 250)",
      ]);
      assert.equal(openedStreams, streamsBeforeTheme);
      await tab2.click();
      await tab2.focus();
      await page.keyboard.press("F2");
      const rename = page.getByRole("dialog", { name: "Rename tab" });
      assert.equal(await rename.count(), 0, "F2 must not rename a terminal");
      await tab2.dblclick();
      assert.equal(await rename.count(), 0, "Double-click must not rename a terminal");
      await tab2.waitFor();
      await tab1.click(); // Context actions must also target a connected background tab.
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
      const tmuxTrigger = page.getByRole("menuitem", {name:"tmux",exact:true});
      await page.waitForFunction(() => [...document.querySelectorAll('[role="menuitem"]')].some(b => b.textContent.trim() === "tmux" && !b.disabled));
      if (width === 1440) await tmuxTrigger.hover();
      else await tmuxTrigger.click();
      for (const name of ["Detach", "Previous window", "Next window", "New window"])
        assert.equal(await page.getByRole("menu",{name:"tmux",exact:true}).getByRole("menuitem",{name:new RegExp("^"+name)}).count(),1);
      const tmuxBounds = await page.getByRole("menu", {name:"tmux",exact:true}).boundingBox();
      assert(tmuxBounds.x >= 0 && tmuxBounds.x + tmuxBounds.width <= width, "tmux submenu must fit the viewport");
      if (width === 1440) {
        const parentBounds = await page.getByRole("menu", {name:"Tab actions",exact:true}).boundingBox();
        assert(tmuxBounds.x >= parentBounds.x + parentBounds.width + 4 || tmuxBounds.x + tmuxBounds.width <= parentBounds.x - 4,
          "tmux flyout must have a visible gap and never overlap the parent menu");
      }
      await capture("tmux-actions");
      const tmuxNext = page.getByRole("menu",{name:"tmux",exact:true}).getByRole("menuitem",{name:/^Next window/});
      if (width === 1440) {
        const from = await tmuxTrigger.boundingBox(), to = await tmuxNext.boundingBox();
        // Move a real pointer diagonally through the menu edge, rather than
        // teleporting directly to an item as locator.click() normally does.
        for (let step = 1; step <= 16; step++) {
          const ratio = step / 16;
          await page.mouse.move(from.x + from.width / 2 + (to.x + to.width / 2 - from.x - from.width / 2) * ratio,
            from.y + from.height / 2 + (to.y + to.height / 2 - from.y - from.height / 2) * ratio);
          await page.waitForTimeout(12);
        }
        await page.waitForTimeout(400);
        assert(await tmuxNext.isVisible(), "tmux flyout must stay open while crossing into it");
      }
      await tmuxNext.click();
      await page.waitForTimeout(50);
      assert(frames.some(frame=>Buffer.isBuffer(frame)&&frame.equals(Buffer.from([2,110]))),"tmux action must send Ctrl+B N to the focused terminal");
      assert.equal(await tab2.getAttribute("aria-selected"), "true", "tmux action must activate its target tab");
      tmuxAttached = false;
      const checksBeforeDetach = tmuxChecks;
      const detachedCheck = page.waitForResponse(response => response.url().endsWith("/tmux") && response.request().method() === "GET");
      if (width===1440) await tab2.click({button:"right"});
      else await surface.getByRole("button",{name:/terminal actions$/}).click();
      await detachedCheck;
      assert(tmuxChecks > checksBeforeDetach, "Opening the menu must check fresh tmux attachment state");
      assert(await tmuxTrigger.isDisabled(), "Detached terminals keep the tmux menu disabled");
      await capture("tab-actions");
      await page.getByRole("menuitem", { name: "Rename" }).click();
      await rename.getByLabel("Title").fill("Build watch");
      await rename.getByRole("button", { name: "Save title" }).click();
      const renamedTab = surface.getByRole("tab", {
        name: "Build watch",
        exact: true,
      });
      async function waitForAccountLayout(matches) {
        for (let i = 0; i < 100; i++) {
          const layout = state.uiState?.terminals?.state?.layout;
          if (layout && matches(layout)) return;
          await page.waitForTimeout(50);
        }
        assert.fail("The expected layout was not saved to the account");
      }
      await waitForAccountLayout(layout => layout.groups.some(g => g.title === "Build watch"));
      const savedGroups = state.uiState.terminals.state.layout.groups;
      assert(savedGroups.some(g => g.title === "Build watch"));
      for (const group of savedGroups) { delete group.title; delete group.sessionTitles; }
      await page.reload();
      await renamedTab.waitFor();
      assert.equal(seq, 2, "Restoring a custom title must reuse the live terminals");
      async function touchMergeIntoPane(source, targetTab, paneName) {
        await targetTab.click();
        const handle = source;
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
          [
            "touchMove",
            { x: dest.x + dest.width * 0.5, y: dest.y + dest.height * 0.85 },
          ],
          ["touchEnd", null],
        ]) {
          await cdp.send("Input.dispatchTouchEvent", {
            type,
            touchPoints: coords ? [coords] : [],
          });
        }
        await cdp.detach();
      }
      await surface.locator(".xterm").nth(1).waitFor({ state: "attached" });
      const beforeSwitch = openedStreams;
      const originalInputs = await surface
        .locator(".xterm-helper-textarea")
        .elementHandles();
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
        const strip = surface.getByRole("tablist", { name: "Terminal workspaces" });
        const stripBounds = await strip.boundingBox();
        await tab1.dragTo(strip, { targetPosition: { x: stripBounds.width - 12, y: stripBounds.height / 2 } });
        assert.equal(await surface.getByRole("tab").nth(2).textContent(), "Luna", "Blank header space moves the dragged tab to the end");
        const restoreBounds = await renamedTab.boundingBox();
        await tab1.dragTo(renamedTab, { targetPosition: { x: 3, y: restoreBounds.height / 2 } });
        assert.equal(await surface.getByRole("tab").nth(1).textContent(), "Luna");
        await tab1.click();
        const pane = surface.getByRole("region", {
          name: "Luna terminal",
          exact: true,
        });
        const box = await pane.boundingBox(),
          from = await renamedTab.boundingBox();
        await page.mouse.move(from.x + 12, from.y + 12);
        await page.mouse.down();
        for (const [side, x, y] of [
          ["right", 0.85, 0.5],
          ["left", 0.15, 0.5],
          ["top", 0.5, 0.15],
          ["bottom", 0.5, 0.85],
        ]) {
          await page.mouse.move(box.x + box.width * x, box.y + box.height * y, {
            steps: 8,
          });
          await page.mouse.move(
            box.x + box.width * x + 1,
            box.y + box.height * y + 1,
          );
          await pane.locator(`[data-drop-side="${side}"]`).waitFor();
        }
        await capture("pane-drop");
        await page.mouse.up();
      } else {
        await touchMergeIntoPane(renamedTab, tab1, "Luna terminal");
      }
      if (width === 1440) await surface.getByRole("separator").waitFor();
      else await surface.getByLabel("Workspace panes").waitFor();
      await page.waitForFunction(() =>
        [...document.querySelectorAll("[data-ssh-pane] .xterm")]
          .filter((el) => el.clientHeight)
          .every((el) => {
            const last = el.querySelector(".xterm-rows")?.lastElementChild;
            return (
              last &&
              last.getBoundingClientRect().bottom <=
                el.parentElement.getBoundingClientRect().bottom + 0.5
            );
          }),
      );
      await surface.getByRole("tab", { name: /Luna \+1/ }).click({ button: "right" });
      await page.getByRole("menuitem", { name: "Rename" }).click();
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
        const separator = surface.getByRole("separator");
        assert.equal(
          await separator.getAttribute("aria-orientation"),
          "horizontal",
        );
        const before = await separator.boundingBox();
        await separator.focus();
        await page.keyboard.press("ArrowUp");
        assert((await separator.boundingBox()).y < before.y);
        await surface
          .getByRole("tab", { name: "Production logs", exact: true })
          .click({ button: "right" });
        await page.getByRole("menuitem", { name: "Focus view" }).click();
        assert.equal(await surface.locator(".xterm:visible").count(), 1);
      } else {
        const switcher = surface.getByLabel("Workspace panes");
        await switcher
          .getByRole("button", { name: "Luna", exact: true })
          .click();
        assert.equal(await surface.locator(".xterm:visible").count(), 1);
        await switcher
          .getByRole("button", { name: "Build watch", exact: true })
          .click();
      }
      assert.equal(
        openedStreams,
        beforeSwitch,
        "Switching, merging and focusing panes reopened a socket",
      );
      for (const input of originalInputs)
        assert(
          await input.evaluate((el) => el.isConnected),
          "xterm was remounted",
        );
      await waitForAccountLayout(layout => layout.groups.some(g => g.title === "Production logs" && g.split === (width !== 1440)));
      let finishLoad;
      slowSessions = new Promise((resolve) => {
        finishLoad = resolve;
      });
      await page.reload();
      const skeleton = page.getByRole("region", { name: "Loading terminals" });
      await skeleton.waitFor();
      assert((await skeleton.boundingBox()).height > width * 0.2);
      await capture("terminal-loading");
      slowSessions = null;
      finishLoad();
      await surface
        .getByRole("tab", { name: "Production logs", exact: true })
        .waitFor();
      assert.equal(seq, 2);
      if (width === 1440) {
        await surface
          .getByRole("tab", { name: "Production logs", exact: true })
          .click({ button: "right" });
        await page.getByRole("menuitem", { name: "Split view" }).click();
      }
      await surface.locator(".xterm").nth(1).waitFor({ state: "attached" });
      for (let i = 0; openedStreams < beforeSwitch + 2 && i < 100; i++)
        await new Promise((resolve) => setTimeout(resolve, 20));
      assert.equal(
        openedStreams,
        beforeSwitch + 2,
        "Reload should attach one stream per session",
      );
      const readSnapshot = () => structuredClone(state.uiState.terminals.state.layout);
      if (width === 1440) await waitForAccountLayout(layout => layout.groups[0]?.split);
      const beforeRestart = await readSnapshot();
      assert.equal(beforeRestart.sessionRefs.length, 2);
      beforeRestart.sessionRefs.forEach((ref) =>
        assert.deepEqual(Object.keys(ref).sort(), [
          "hostId",
          "id",
          "workspaceId",
        ]),
      );
      const oldIds = sessions.splice(0).map((s) => s.id);
      failInventoryOnce = true;
      await page.reload();
      const retryInventory = surface
        .getByRole("alert")
        .getByRole("button", { name: "Retry" });
      await retryInventory.waitFor();
      assert.deepEqual(await readSnapshot(), beforeRestart);
      failFirstConnection = Promise.resolve(); // one transient recovery failure must not block the other host
      await retryInventory.click();
      await surface
        .getByRole("tab", { name: "Production logs", exact: true })
        .waitFor();
      await page.waitForFunction(
        () =>
          document.querySelectorAll(
            '[data-ssh-pane][data-stream-state="ready"]',
          ).length === 2,
      );
      const restored = await readSnapshot();
      assert.equal(restored.groups.length, 1);
      assert.equal(
        new Set(beforeRestart.sessionRefs.map((ref) => ref.workspaceId)).size,
        2,
      );
      for (const old of beforeRestart.sessionRefs) {
        assert.match(old.workspaceId, /^[a-f0-9-]{36}$/);
        assert.equal(
          restored.sessionRefs.find((ref) => ref.hostId === old.hostId)
            .workspaceId,
          old.workspaceId,
        );
      }
      assert.equal(restored.groups[0].title, beforeRestart.groups[0].title);
      assert.equal(restored.groups[0].axis, beforeRestart.groups[0].axis);
      assert.equal(restored.groups[0].split, beforeRestart.groups[0].split);
      assert(restored.groups[0].ids.every((id) => !oldIds.includes(id)));
      const hostFor = (snap, id) =>
        snap.sessionRefs.find((ref) => ref.id === id)?.hostId;
      assert.deepEqual(
        restored.groups[0].ids.map((id) => hostFor(restored, id)),
        beforeRestart.groups[0].ids.map((id) => hostFor(beforeRestart, id)),
      );
      assert.equal(
        hostFor(restored, restored.groups[0].focus),
        hostFor(beforeRestart, beforeRestart.groups[0].focus),
      );
      assert.equal(restored.active, restored.groups[0].id);
      const beforeDetach = openedStreams;
      const header = surface.locator("[data-ssh-header]");
      const headerBox = await header.boundingBox();
      assert.equal(
        await surface
          .getByRole("button", { name: "New tab from pane" })
          .count(),
        0,
      );
      if (width === 1440) {
        const handle = surface.getByLabel("Drag Build watch pane");
        const workspace = surface.getByRole("tab", {
          name: "Production logs",
          exact: true,
        });
        const slot = workspace.locator("..");
        await handle.dragTo(slot, { targetPosition: { x: 2, y: 12 } });
        assert.equal(
          await surface.getByRole("tab").nth(1).textContent(),
          "Build watch",
        );
        await workspace.click();
        const destinationPane = surface.locator("[data-ssh-pane]:visible").first();
        await renamedTab.dragTo(destinationPane, { targetPosition: { x: 10, y: 40 } });
        await surface.getByRole("separator").waitFor();
        await surface.getByLabel("Drag Build watch pane").dragTo(header, {
          targetPosition: { x: headerBox.width - 3, y: headerBox.height / 2 },
        });
      } else {
        const handle = await surface.getByLabel("Drag Build watch pane").boundingBox();
        const target = {
          x: headerBox.x + headerBox.width - 3,
          y: headerBox.y + 2,
          width: 1,
          height: 1,
        };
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
      assert.equal(
        openedStreams,
        beforeDetach,
        "Detaching a pane reopened a socket",
      );
      await surface.getByRole("button", { name: "Close Miro session" }).click();
      await capture("close-dialog");
      const initialDeletes = deleteRequests;
      await page
        .getByRole("button", { name: "Keep open", exact: true })
        .press("Escape");
      await page
        .getByRole("dialog", { name: "Close terminal session?" })
        .waitFor({ state: "hidden" });
      assert.equal(deleteRequests, initialDeletes);
      await surface.getByRole("button", { name: "Close Miro session" }).click();
      let releaseClose;
      failFirstClose = new Promise((resolve) => {
        releaseClose = resolve;
      });
      await page
        .getByRole("button", { name: "Keep open", exact: true })
        .press("Enter");
      assert.equal(
        await page.getByRole("button", { name: "Ending…" }).isDisabled(),
        true,
      );
      await page.keyboard.press("Escape");
      await page
        .getByRole("dialog", { name: "Close terminal session?" })
        .waitFor();
      await page.keyboard.press("Enter");
      assert.equal(deleteRequests, initialDeletes + 1);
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
      await waitForAccountLayout(layout => layout.active === "catalog" && layout.sessionRefs.length === 1);
      await page.reload();
      await surface
        .getByRole("button", { name: "Connect to Luna", exact: true })
        .waitFor();
      assert.equal(await catalog.getAttribute("aria-selected"), "true");
      assert.equal(seq, 4);
      assert.equal(sessions.length, 1);
      await surface.getByLabel("Edit Luna").click();
      assert.equal(
        await target.getByLabel("Password", { exact: true }).inputValue(),
        "",
      );
      await dialog
        .getByText("Resume last tmux session", { exact: true })
        .click();
      await dialog.getByLabel("Connection route").click();
      await page.getByRole("option", { name: "Via a saved SSH host" }).click();
      await dialog.getByLabel("Jump host", { exact: true }).click();
      await page.getByRole("option", { name: "Miro", exact: true }).click();
      await dialog.getByRole("button", { name: "Save host" }).click();
      await dialog.waitFor({ state: "hidden" });
      assert.equal(saved.jumpHostId, "miro");
      assert.equal(saved.resumeTmux, false);
      assert.equal(saved.password, undefined);
      async function forgetAndConfigure(name, method) {
        const beforePosts = requests.length;
        const beforeSessions = sessions.map((session) => session.id);
        await surface.getByLabel("Edit " + name).click();
        assert.equal(await resumeToggle.isChecked(), name !== "Luna");
        const dest = dialog.getByRole("group", { name: "Destination" });
        const field = dest.getByLabel(
          method === "key" ? "Private key" : "Password",
          { exact: true },
        );
        await field.fill("unsaved-test-credential");
        if (method === "key")
          await dest.getByLabel("Key passphrase (optional)").fill("draft-test");
        await dialog
          .getByRole("button", { name: "Forget credentials", exact: true })
          .click();
        if (method === "password") {
          let finish;
          forgetGate = new Promise((resolve) => {
            finish = resolve;
          });
          await dialog.getByRole("button", { name: "Confirm forget" }).click();
          assert(
            await dialog
              .getByRole("button", { name: "Forgetting…" })
              .isDisabled(),
          );
          finish();
          await dialog
            .getByRole("alert")
            .getByText("Could not clear saved credentials")
            .waitFor();
          assert.equal(await field.inputValue(), "unsaved-test-credential");
        }
        await dialog.getByRole("button", { name: "Confirm forget" }).click();
        await dialog.getByRole("button", { name: "Test connection" }).waitFor();
        assert.equal(await dest.getByLabel("Username").inputValue(), "");
        assert.equal(await field.inputValue(), "");
        if (method === "key")
          assert.equal(
            await dest.getByLabel("Key passphrase (optional)").inputValue(),
            "",
          );
        await dialog.getByLabel("Close SSH settings").click();
        await surface
          .getByRole("button", { name: "Set up SSH for " + name })
          .click();
        assert.equal(requests.length, beforePosts);
        assert.deepEqual(
          sessions.map((s) => s.id),
          beforeSessions,
        );
        await dest.getByLabel("Username").fill("operator");
        await field.fill("test-only");
        await dialog.getByRole("button", { name: "Save host" }).click();
        await dialog.waitFor({ state: "hidden" });
        await surface
          .getByRole("button", { name: "Connect to " + name })
          .waitFor();
      }
      await forgetAndConfigure("Luna", "password");
      await surface.getByLabel("Edit Luna").click();
      await dialog.getByRole("button", { name: "Remove host" }).click();
      await dialog.getByRole("button", { name: "Confirm removal" }).click();
      await dialog.waitFor({ state: "hidden" });
      assert.equal(hosts.length, 1);
      await forgetAndConfigure("Miro", "key");
      const live = sessions[0].id;
      await surface
        .getByRole("tab", { name: "Production logs", exact: true })
        .click();
      await surface.locator(".xterm-screen").first().waitFor();
      await streams
        .get(live)
        .close({ code: 1011, reason: "temporary network interruption" });
      await surface.getByText(/Connection interrupted. Retrying in/).waitFor();
      await surface
        .getByText(/Connection interrupted. Retrying in/)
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
      else {
        await existing.click();
        const destinationPane = surface.getByRole("region", { name: "Luna terminal", exact: true });
        await extra.dragTo(destinationPane, { targetPosition: { x: 10, y: 40 } });
      }
      if (width === 1440) await surface.getByRole("separator").waitFor();
      else await surface.getByLabel("Workspace panes").waitFor();
      const ending = sessions.pop().id;
      await streams
        .get(ending)
        .close({ code: 1000, reason: "SSH session closed" });
      await surface.getByRole("separator").waitFor({ state: "hidden" });
      assert.equal(await surface.getByRole("tab").count(), 2);
      sessions.pop();
      await streams
        .get(live)
        .close({ code: 1000, reason: "SSH session closed" });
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
      await waitForTabStream(second);
      assert.equal(
        await surface
          .getByRole("tablist")
          .locator("[data-stream-ready]")
          .count(),
        0,
      );

      await capture("duplicate-sessions");
      const lost = sessions.pop(); // simulate broker restart while the selected tab is open
      const replacement = page.waitForResponse(
        (r) =>
          r.url().endsWith("/api/ssh-sessions") &&
          r.request().method() === "POST",
      );
      await streams
        .get(lost.id)
        .close({ code: 1011, reason: "broker restarted" });
      const replacementId = (await (await replacement).json()).id;
      await surface
        .locator(
          `[data-ssh-pane="${replacementId}"][data-stream-state="ready"]`,
        )
        .waitFor({ state: "attached" });
      await surface
        .getByRole("tab", { name: "Miro (2)", exact: true })
        .waitFor();
      assert.equal(sessions.length, 2);
      assert(sessions.every((s) => s.id !== lost.id));
      await show();
      failFirstConnection = new Promise((resolve) => {
        releaseConnection = resolve;
      });
      await connectMiro.click();
      await surface
        .getByRole("button", { name: "Cancel connection" })
        .waitFor();
      releaseConnection();
      await surface.getByText(/Could not reach Miro. Retrying/).waitFor();
      const totalRequests = requests.length;
      await surface.getByRole("button", { name: "Cancel connection" }).click();
      await connectMiro.waitFor();
      assert.equal(await connectMiro.isEnabled(), true);
      await new Promise((r) => setTimeout(r, 1100));
      assert.equal(requests.length, totalRequests);
      for (let i = 0; i < 8; i++) {
        await connectMiro.click();
        await surface
          .getByRole("tab", { name: `Miro (${i + 3})`, exact: true })
          .waitFor();
        if (i === 3 && width === 1440) {
          const strip = surface.getByRole("tablist");
          const dimensions = await strip.evaluate((el) => ({
            overflow: el.scrollWidth > el.clientWidth,
            tab: el.querySelector("[data-tab-slot]").clientWidth,
          }));
          assert.equal(dimensions.overflow, false);
          assert(dimensions.tab >= 134 && dimensions.tab <= initialWidths[1]);
        }
        if (i < 7) await show();
      }
      const overflow = await surface.getByRole("tablist").evaluate((el) => ({
        scroll: el.scrollWidth > el.clientWidth,
        bar: getComputedStyle(el).scrollbarWidth,
        height: el.offsetHeight - el.clientHeight,
      }));
      assert.deepEqual(overflow, { scroll: true, bar: "none", height: 0 });
      assert(
        await surface.getByRole("button", { name: "New terminal", exact: true }).isVisible(),
      );
      await capture("ten-tabs");
      const failedPane = sessions.pop();
      const profile = hosts.find((h) => h.id === failedPane.hostId);
      profile.hasCredentials = false;
      await waitForAccountLayout(layout => layout.active === failedPane.workspaceId);
      const postsBeforeForgotten = requests.length;
      await page.reload();
      const stalePane = surface.locator(`[data-ssh-pane="${failedPane.workspaceId}"]`);
      await stalePane
        .getByText("Set up SSH credentials to reconnect.")
        .waitFor();
      assert.equal(requests.length, postsBeforeForgotten);
      await stalePane.getByRole("button", { name: "Edit host" }).click();
      await dialog.getByLabel("Username", { exact: true }).fill("operator");
      await dialog.getByLabel("Private key", { exact: true }).fill("test-only");
      await dialog.getByRole("button", { name: "Save host" }).click();
      await dialog.waitFor({ state: "hidden" });
      let finishRecovery;
      failFirstConnection = new Promise((resolve) => {
        finishRecovery = resolve;
      });
      await stalePane.getByRole("button", { name: "Reconnect" }).click();
      await stalePane
        .getByRole("button", { name: "Cancel", exact: true })
        .click();
      await stalePane.getByText("Reconnection paused.").waitFor();
      finishRecovery();
      await stalePane.getByRole("button", { name: "Reconnect" }).click();
      await stalePane.waitFor({ state: "detached" });
      assert.equal(sessions.length, 10);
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
