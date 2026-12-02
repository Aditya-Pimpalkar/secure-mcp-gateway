// Loads each dashboard screen in headless Chromium, in light and dark mode, and fails on any axe violation
// against WCAG 2.0/2.1/2.2 A and AA. Usage: DASHBOARD_URL=http://127.0.0.1:8090 node check.mjs
import { chromium } from "playwright";
import { AxeBuilder } from "@axe-core/playwright";

const base = (process.env.DASHBOARD_URL || "http://127.0.0.1:8090").replace(/\/$/, "");
const routes = ["#/overview", "#/live", "#/sessions", "#/approvals", "#/eval", "#/agents", "#/playground/research-bot"];
const tags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

const browser = await chromium.launch();
let failures = 0;
try {
  // a session detail page, if the feed has one
  const probe = await (await fetch(`${base}/api/decisions?limit=50`)).json().catch(() => []);
  const withSession = Array.isArray(probe) ? probe.find(d => d.sessionId) : null;
  if (withSession) routes.push(`#/session/${withSession.sessionId}?d=${withSession.id}`);

  for (const scheme of ["light", "dark"]) {
    const context = await browser.newContext({ colorScheme: scheme });
    const page = await context.newPage();
    for (const route of routes) {
      await page.goto(`${base}/${route}`);
      await page.waitForTimeout(1200); // views fetch their data after load
      const result = await new AxeBuilder({ page }).withTags(tags).analyze();
      const label = `${scheme.padEnd(5)} ${route.split("?")[0]}`;
      if (result.violations.length === 0) {
        console.log(`ok    ${label}`);
        continue;
      }
      failures += result.violations.length;
      console.log(`FAIL  ${label}`);
      for (const v of result.violations) {
        console.log(`      ${v.id} (${v.impact}): ${v.help}`);
        for (const n of v.nodes.slice(0, 3)) console.log(`        ${n.target.join(" ")}  ${n.failureSummary?.split("\n")[1]?.trim() ?? ""}`);
      }
    }
    await context.close();
  }
} finally {
  await browser.close();
}
if (failures) {
  console.log(`\n${failures} accessibility violation(s)`);
  process.exit(1);
}
console.log("\nno accessibility violations");
