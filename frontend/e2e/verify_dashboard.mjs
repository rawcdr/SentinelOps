import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright";

const BASE_URL = process.env.BASE_URL ?? "http://127.0.0.1:5173";
const SCREENSHOT_DIR = path.resolve(process.env.SCREENSHOT_DIR ?? "../metrics/phase_08_dashboard/screenshots");
const OUT_JSON = path.resolve(process.env.OUT_JSON ?? "../metrics/phase_08_dashboard/reports/browser_smoke.json");

function resolveExecutablePath() {
  const candidates = [
    process.env.CHROME_PATH,
    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
  ].filter(Boolean);
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return undefined;
}

async function run() {
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  fs.mkdirSync(path.dirname(OUT_JSON), { recursive: true });

  const executablePath = resolveExecutablePath();
  if (!executablePath) {
    throw new Error("No local Chrome or Edge binary found for Playwright headless verification.");
  }

  const browser = await chromium.launch({ executablePath, headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();

  const pageErrors = [];
  const consoleErrors = [];
  let sawXActorRoleHeader = false;
  let testingDirectSpoof = false;
  const routesReport = [];
  const screenshots = [];

  page.on("pageerror", (err) => pageErrors.push(err.message));
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      consoleErrors.push(msg.text());
    }
  });
  page.on("request", (req) => {
    if (testingDirectSpoof) return;
    const hdrs = req.headers();
    if ("x-actor-role" in hdrs) {
      sawXActorRoleHeader = true;
    }
  });

  async function saveShot(filename, route, description) {
    const target = path.join(SCREENSHOT_DIR, filename);
    await page.screenshot({ path: target, fullPage: true });
    const stat = fs.statSync(target);
    screenshots.push({
      filename,
      route,
      description,
      bytes: stat.size,
      path: target,
    });
  }

  async function recordRoute(routeName, urlPath, verifyFn) {
    const t0 = performance.now();
    await page.goto(`${BASE_URL}${urlPath}`, { waitUntil: "networkidle" });
    await verifyFn();
    const durationMs = Number((performance.now() - t0).toFixed(2));
    routesReport.push({ route: urlPath, name: routeName, passed: true, load_ms: durationMs });
  }

  // Track loading indicator on a temporarily delayed /api/v1/incidents fetch
  let loadingStateObserved = false;
  const incidentDelayHandler = async (route) => {
    await new Promise((r) => setTimeout(r, 450));
    await route.continue().catch(() => {});
  };
  await page.route("**/api/v1/incidents/?*", incidentDelayHandler);

  await page.goto(`${BASE_URL}/incidents`, { waitUntil: "domcontentloaded" });
  try {
    await page.getByText(/Loading/i).first().waitFor({ timeout: 2500 });
    loadingStateObserved = true;
  } catch {
    loadingStateObserved = false;
  }
  await page.waitForLoadState("networkidle");
  await page.unroute("**/api/v1/incidents/?*", incidentDelayHandler);

  // 1. Overview (/)
  await recordRoute("Overview", "/", async () => {
    await page.getByText("INC-000001").first().waitFor({ timeout: 8000 });
    await page.getByText("Last synced").first().waitFor({ timeout: 5000 });
    await saveShot("01_overview.png", "/", "Main operational command center overview with KPIs and charts");
  });

  // 2. Incidents (/incidents) + Empty filtered state
  let firstIncidentHref = "/incidents";
  await recordRoute("Incidents", "/incidents", async () => {
    await page.getByText("INC-000001").first().waitFor({ timeout: 8000 });
    const searchBox = page.getByLabel("Search incidents");
    await searchBox.fill("nonexistent-filter-zzz");
    await page.getByText("No incidents matched the current filters.").waitFor({ timeout: 5000 });
    await searchBox.fill("");
    const link = page.locator("a", { hasText: "INC-000001" }).first();
    firstIncidentHref = (await link.getAttribute("href")) ?? "/incidents";
    await saveShot("02_incidents.png", "/incidents", "Filterable incident ledger with lifecycle actions");
  });

  // 3. Incident Detail (/incidents/:id) — observed evidence vs HYPOTHESIS ONLY
  await recordRoute("IncidentDetail", firstIncidentHref, async () => {
    await page.getByText("HYPOTHESIS ONLY").first().waitFor({ timeout: 8000 });
    await saveShot("03_incident_detail.png", firstIncidentHref, "Incident detail separating confirmed evidence from AI hypotheses");
  });

  // 4. Investigations (/investigations)
  await recordRoute("Investigations", "/investigations", async () => {
    await page.getByText("Context Loading").first().waitFor({ timeout: 8000 });
    await page.getByText("Critic").first().waitFor({ timeout: 5000 });
    await saveShot("04_investigations.png", "/investigations", "LangGraph investigation pipeline stages and Critic verdict");
  });

  // 5. Remediations (/remediations) — Auth Gate + Invalid Token + Approver & Executor RBAC Separation
  let rbacChecks = {};
  await recordRoute("Remediations", "/remediations", async () => {
    // 5a. Unauthenticated state blocked
    await page.getByText("Authentication Required").waitFor({ timeout: 5000 });
    rbacChecks.unauthGateDisplayed = true;

    // 5b. Invalid token shows auth error (expected 401 response)
    await page.getByLabel("Bearer Token").fill("bad-invalid-token");
    await page.getByRole("button", { name: "Verify Session" }).click();
    await page.getByText(/Invalid/i).first().waitFor({ timeout: 5000 });
    rbacChecks.invalidTokenRejected = true;

    // 5c. Sign in as viewer: Approve & Execute both disabled
    await page.getByLabel("Bearer Token").fill("tok-viewer");
    await page.getByRole("button", { name: "Verify Session" }).click();
    await page.getByText("ROLE: viewer", { exact: true }).first().waitFor({ timeout: 5000 });
    await page.getByRole("button", { name: "Approve" }).waitFor({ timeout: 5000 });
    rbacChecks.viewerApproveDisabled = await page.getByRole("button", { name: "Approve" }).isDisabled();
    rbacChecks.viewerExecuteDisabled = await page.getByRole("button", { name: "Execute" }).isDisabled();

    // 5d. Switch to approver (tok-approver): Approve ENABLED, Execute DISABLED on AWAITING_APPROVAL plan
    await page.getByRole("button", { name: "Sign Out" }).click();
    await page.getByLabel("Bearer Token").fill("tok-approver");
    await page.getByRole("button", { name: "Verify Session" }).click();
    await page.getByText("ROLE: approver", { exact: true }).first().waitFor({ timeout: 5000 });
    const awaitingRow = page.locator("tr", { hasText: "AWAITING_APPROVAL" }).first();
    await awaitingRow.waitFor({ timeout: 5000 });
    await awaitingRow.click();
    await page.getByText("checkout-service").first().waitFor({ timeout: 5000 });
    await page.getByRole("button", { name: "Approve" }).waitFor({ timeout: 5000 });
    rbacChecks.approverApproveEnabled = !(await page.getByRole("button", { name: "Approve" }).isDisabled());
    rbacChecks.approverExecuteDisabled = await page.getByRole("button", { name: "Execute" }).isDisabled();
    await saveShot("05_remediations_approver_rbac.png", "/remediations", "Remediation governance authenticated as approver");

    // 5e. Direct API call as approver attempting execute -> must fail with 403 Forbidden (server RBAC authoritative)
    testingDirectSpoof = true;
    let apiResp = { status: 0 };
    try {
      apiResp = await page.evaluate(async () => {
        const listRes = await fetch("/api/v1/remediations/", { headers: { Authorization: "Bearer tok-approver" } });
        const listData = await listRes.json();
        const targetPlan = listData.plans?.find((p) => p.plan_status === "AWAITING_APPROVAL") ?? listData.plans?.[0];
        if (!targetPlan?.id) return { status: 0 };
        const exRes = await fetch(`/api/v1/remediations/${targetPlan.id}/execute`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: "Bearer tok-approver",
            "X-Actor-Role": "executor",
          },
          body: JSON.stringify({ dry_run: false }),
        });
        return { status: exRes.status };
      });
    } finally {
      testingDirectSpoof = false;
    }
    rbacChecks.approverDirectExecuteBypassStatus = apiResp.status;

    // 5f. Approve AWAITING_APPROVAL plan live in browser UI, then switch to executor (tok-executor): Approve DISABLED, Execute ENABLED
    await page.getByRole("button", { name: "Approve" }).click();
    const approvedRow = page.locator("tr", { hasText: "APPROVED" }).first();
    await approvedRow.waitFor({ timeout: 5000 });
    await page.getByRole("button", { name: "Sign Out" }).click();
    await page.getByLabel("Bearer Token").fill("tok-executor");
    await page.getByRole("button", { name: "Verify Session" }).click();
    await page.getByText("ROLE: executor", { exact: true }).first().waitFor({ timeout: 5000 });
    await approvedRow.waitFor({ timeout: 5000 });
    await approvedRow.click();
    rbacChecks.executorApproveDisabled = await page.getByRole("button", { name: "Approve" }).isDisabled();
    rbacChecks.executorExecuteEnabled = !(await page.getByRole("button", { name: "Execute" }).isDisabled());
    await saveShot("06_remediations_executor_rbac.png", "/remediations", "Remediation governance authenticated as executor after approval");
  });

  // 6. Recovery (/recovery) — first navigate via SPA sidebar preserving tok-executor session, and test unauthenticated guard too
  let noDirectRecoveredBtn = false;
  {
    const t0 = performance.now();
    await page.locator("nav a[href='/recovery']").click();
    await page.getByText("RECOVERED", { exact: true }).first().waitFor({ timeout: 8000 });
    await page.getByText("NOT_RECOVERED", { exact: true }).first().waitFor({ timeout: 8000 });
    const markRecoveredButtons = await page.getByRole("button", { name: /Mark Recovered/i }).count();
    noDirectRecoveredBtn = markRecoveredButtons === 0;
    await saveShot("07_recovery.png", "/recovery", "Independent recovery verification states and SLO targets");
    routesReport.push({
      route: "/recovery",
      name: "Recovery",
      passed: true,
      load_ms: Number((performance.now() - t0).toFixed(2)),
    });
  }

  // 7. Services & Topology (/services)
  await recordRoute("ServicesTopology", "/services", async () => {
    await page.getByLabel("Service Dependency Topology Graph").waitFor({ timeout: 8000 });
    await page.getByText("checkout-service").first().waitFor({ timeout: 5000 });
    await saveShot("08_services_topology.png", "/services", "Service dependency topology graph and active incident state");
  });

  // 8. Telemetry (/telemetry)
  await recordRoute("Telemetry", "/telemetry", async () => {
    await page.getByText(/unavailable/i).first().waitFor({ timeout: 8000 });
    await saveShot("09_telemetry.png", "/telemetry", "Telemetry explorer showing honest unavailable external backends");
  });

  // 9. Platform Health (/platform) + Manual Refresh button check
  await recordRoute("PlatformHealth", "/platform", async () => {
    await page.getByTestId("isolation-invariant-banner").waitFor({ timeout: 8000 });
    await page.getByText("Detection Engine").first().waitFor({ timeout: 5000 });
    await page.getByRole("button", { name: "Refresh" }).click();
    await page.getByText("Last synced").first().waitFor({ timeout: 5000 });
    await saveShot("10_platform_health.png", "/platform", "Platform health probes and Ollama failure-isolation banner");
  });

  await browser.close();

  const unexpectedConsoleErrors = consoleErrors.filter(
    (msg) => !msg.includes("401") && !msg.includes("403")
  );

  const summary = {
    timestamp_utc: new Date().toISOString(),
    executable_path: executablePath,
    base_url: BASE_URL,
    routes_verified: routesReport,
    loading_state_observed: loadingStateObserved,
    rbac_checks: rbacChecks,
    no_direct_recovered_override_button: noDirectRecoveredBtn,
    client_never_sent_x_actor_role: !sawXActorRoleHeader,
    page_errors: pageErrors,
    expected_auth_console_messages: consoleErrors.length - unexpectedConsoleErrors.length,
    unexpected_console_errors: unexpectedConsoleErrors,
    screenshots,
  };

  fs.writeFileSync(OUT_JSON, JSON.stringify(summary, null, 2), "utf-8");
  console.log(JSON.stringify(summary, null, 2));

  if (
    pageErrors.length > 0 ||
    unexpectedConsoleErrors.length > 0 ||
    sawXActorRoleHeader ||
    !rbacChecks.unauthGateDisplayed ||
    !rbacChecks.invalidTokenRejected ||
    !rbacChecks.viewerApproveDisabled ||
    !rbacChecks.viewerExecuteDisabled ||
    !rbacChecks.approverApproveEnabled ||
    !rbacChecks.approverExecuteDisabled ||
    rbacChecks.approverDirectExecuteBypassStatus !== 403 ||
    !rbacChecks.executorApproveDisabled ||
    !rbacChecks.executorExecuteEnabled ||
    !noDirectRecoveredBtn
  ) {
    process.exitCode = 1;
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
