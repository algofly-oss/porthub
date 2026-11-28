const assert = require("node:assert/strict");
const { launchBrowser } = require("./browser.cjs");
(async () => {
  const base = new URL(process.env.PORTHUB_TEST_UI_URL);
  assert(["localhost", "127.0.0.1"].includes(base.hostname));
  const { makeDemoData, handleDemoRequest } = await import(
    "../src/shared/demo/data.mjs"
  );
  const browser = await launchBrowser();
  try {
    for (const width of [1440, 402]) {
      const context = await browser.newContext({
        viewport: { width, height: 900 },
        serviceWorkers: "block",
      });
      await context.addInitScript(() => {
        delete Object.getPrototypeOf(navigator).serviceWorker;
      });
      const page = await context.newPage(),
        state = makeDemoData(),
        errors = [];
      const secret = "JBSWY3DPEHPK3PXP",
        codes = ["AAAA-BBBB-CCCC-DDDD", "AAAA-BBBB-CCCC-EEEE"],
        challenge = "opaque-test-challenge",
        otp = "123456",
        password = "fixture-only";
      let stallConfirm = false, loseConfirmationReply = false;
      let releaseConfirmation;
      let releaseVerification;
      const stalledVerification = new Promise((resolve) => {
        releaseVerification = resolve;
      });
      let enabled = false,
        authenticated = true,
        used = false,
        generation = 0;
      page.on("pageerror", (err) => errors.push(err.message));
      await page.route("**/api/**", async (route) => {
        const req = route.request(),
          path = new URL(req.url()).pathname;
        let body = {},
          status = 200;
        const data = req.postDataJSON() || {};
        if (path === "/api/access/invitations/preview")
          body = {
            workspace: "Demo",
            role: "member",
            email: "demo@example.org",
            expires_at: new Date(Date.now() + 86400000).toISOString(),
          };
        else if (path === "/api/access/invitations/accept") {
          assert(authenticated);
          assert.equal(data.token, "fake-invite");
          body = { workspace_id: "fixture-workspace" };
        } else if (path === "/api/auth/me" && !authenticated) {
          body = { detail: "User not logged in" };
          status = 401;
        } else if (path === "/api/auth/signin") {
          assert.equal(data.password, password);
          body = { requiresTwoFactor: true, challenge };
        } else if (path === "/api/auth/2fa") {
          body = { enabled, recoveryCodesRemaining: used ? 1 : 2 };
        } else if (path === "/api/auth/2fa/enroll") {
          assert.equal(data.password, password);
          body = {
            secret,
            uri:
              "otpauth://totp/PortHub:demo?secret=" +
              secret +
              "&issuer=PortHub",
          };
        } else if (
          path === "/api/auth/2fa/confirm" ||
          path === "/api/auth/2fa/recovery"
        ) {
          if (stallConfirm && path.endsWith("/confirm")) {
            await new Promise(resolve => { releaseConfirmation = resolve; });
            return route.abort().catch(()=>{});
          }
          if (loseConfirmationReply && path.endsWith("/confirm")) {
            enabled = true;
            loseConfirmationReply = false;
            return route.abort("connectionreset");
          }
          if (data.code !== otp) {
            status = 400;
            body = { detail: "Incorrect authenticator code." };
          } else {
            if (path.endsWith("/recovery"))
              assert.equal(data.password, password);
            enabled = true;
            generation++;
            body = { recoveryCodes: codes };
          }
        } else if (path === "/api/auth/2fa/disable") {
          assert.equal(data.password, password);
          assert.equal(data.code, otp);
          enabled = false;
        } else if (path === "/api/auth/2fa/verify") {
          assert.equal(data.challenge, challenge);
          if (data.code === codes[0] && !used) {
            authenticated = true;
            used = true;
            body = { msg: "success" };
          } else {
            status = 401;
            await stalledVerification;
            body = { detail: "Invalid verification code." };
          }
        } else {
          try {
            body = handleDemoRequest(
              state,
              req.method().toLowerCase(),
              req.url(),
              data,
            );
          } catch {}
        }
        await route.fulfill({
          status,
          contentType: "application/json",
          body: JSON.stringify(body),
        });
      });
      await page.goto(base + "home?view=settings&tab=security");
      await page.getByRole("button", { name: "Set up authenticator" }).click();
      const dialog = page.getByRole("dialog");
      await dialog
        .getByLabel("Current password", { exact: true })
        .fill(password);
      await dialog
        .getByRole("button", { name: "Continue", exact: true })
        .click();
      await dialog
        .getByRole("img", { name: "Authenticator setup QR code" })
        .waitFor();
      await dialog.getByText("Enter a setup key instead").click();
      assert.equal(await dialog.locator("code").textContent(), secret);
      await dialog.getByLabel("Authenticator code").fill("999999");
      await dialog.getByRole("button", { name: "Verify and enable" }).click();
      await dialog.getByRole("alert").waitFor();
      await dialog.getByLabel("Authenticator code").fill(otp);
      stallConfirm = true;
      await dialog.getByRole("button", { name: "Verify and enable" }).click();
      await dialog.getByRole("button", { name: "Enabling…" }).waitFor();
      if (width === 402) await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
      await dialog.getByText(/request was interrupted/i).waitFor({timeout: 17000});
      assert.equal(await dialog.getByLabel("Authenticator code").inputValue(), otp);
      assert.equal(await dialog.locator("code").textContent(), secret);
      assert(!enabled);
      releaseConfirmation();
      stallConfirm = false;
      await dialog.getByRole("button", { name: "Verify and enable" }).click();
      await dialog.getByRole("list", { name: "Recovery codes" }).waitFor();
      assert.deepEqual(
        await dialog
          .getByRole("list", { name: "Recovery codes" })
          .locator("li")
          .allTextContents(),
        codes,
      );
      const downloading = page.waitForEvent("download");
      await dialog.getByRole("button", { name: "Download codes" }).click();
      assert.equal(
        (await downloading).suggestedFilename(),
        "porthub-recovery-codes.txt",
      );
      await dialog.getByRole("button", { name: "I saved my codes" }).click();
      await page
        .getByRole("button", { name: "Replace recovery codes" })
        .click();
      await dialog
        .getByLabel("Current password", { exact: true })
        .fill(password);
      await dialog.getByLabel("Authenticator code").fill(otp);
      await dialog.getByRole("button", { name: "Generate new codes" }).click();
      await dialog.getByRole("button", { name: "I saved my codes" }).click();
      assert.equal(generation, 2);
      authenticated = false;
      await page.goto(base + "account/signin");
      await page.getByLabel("Email", { exact: true }).fill("demo@example.org");
      await page.getByLabel("Password", { exact: true }).fill(password);
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await page
        .getByRole("heading", { name: "Verify your identity" })
        .waitFor();
      await page.getByLabel("Authenticator code").fill("000000");
      await page.getByRole("button", { name: "Verify and sign in" }).click();
      await page.getByRole("button", { name: "Verifying…" }).waitFor();
      await page.getByLabel("Authenticator code").fill(otp);
      releaseVerification();
      await page
        .getByText("Invalid verification code.", { exact: true })
        .waitFor();
      assert.equal(
        await page.getByLabel("Authenticator code").inputValue(),
        otp,
        "An earlier failed attempt must preserve new input",
      );
      assert(
        await page
          .getByRole("button", { name: "Verify and sign in" })
          .isEnabled(),
      );
      assert(!authenticated);
      await page.getByRole("button", { name: "Back to sign in" }).click();
      assert.equal(
        await page.getByLabel("Password", { exact: true }).inputValue(),
        "",
      );
      await page.getByLabel("Password", { exact: true }).fill(password);
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await page
        .getByRole("heading", { name: "Verify your identity" })
        .waitFor();
      await page.getByRole("button", { name: "Use a recovery code" }).click();
      await page.getByLabel("Recovery code", { exact: true }).fill(codes[0]);
      await page.getByRole("button", { name: "Verify and sign in" }).click();
      await page.waitForURL("**/home");
      assert(used && authenticated);
      const stored = await page.evaluate(() =>
        JSON.stringify([
          Object.entries(localStorage),
          Object.entries(sessionStorage),
        ]),
      );
      for (const value of [secret, challenge, ...codes])
        assert(!stored.includes(value));
      await page.goto(base + "home?view=settings&tab=security");
      await page
        .getByRole("button", { name: "Turn off two-factor authentication" })
        .click();
      await dialog
        .getByLabel("Current password", { exact: true })
        .fill(password);
      await dialog.getByLabel("Authenticator code").fill(otp);
      await dialog
        .getByRole("button", { name: "Turn off", exact: true })
        .click();
      await page
        .getByRole("button", { name: "Set up authenticator" })
        .waitFor();
      await page.getByRole("button", { name: "Set up authenticator" }).click();
      await dialog.getByLabel("Current password", { exact: true }).fill(password);
      await dialog.getByRole("button", { name: "Continue" }).click();
      await dialog.getByLabel("Authenticator code").fill(otp);
      loseConfirmationReply = true;
      await dialog.getByRole("button", { name: "Verify and enable" }).click();
      await page.getByText(/Two-factor authentication is enabled\. Use Replace recovery codes/).waitFor();
      await page.getByRole("button", { name: "Replace recovery codes" }).waitFor();
      assert.equal(await page.getByRole("list", { name: "Recovery codes" }).count(), 0);
      authenticated = false;
      used = false;
      await page.goto(base + "join#fake-invite");
      await page.getByLabel("Password", { exact: true }).fill(password);
      await page.getByRole("button", { name: "Sign In & Join" }).click();
      await page
        .getByRole("heading", { name: "Verify your identity" })
        .waitFor();
      assert(!authenticated);
      await page.getByRole("button", { name: "Use a recovery code" }).click();
      await page.getByLabel("Recovery code").fill(codes[0]);
      await page.getByRole("button", { name: "Verify and sign in" }).click();
      await page.waitForURL("**/home?view=access&workspace=fixture-workspace");
      assert(enabled);
      assert.deepEqual(errors, []);
      await context.close();
      console.log(
        "PASS setup, QR, verification, recovery, replacement and disable at " +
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
