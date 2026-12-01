import { expect, test } from "@playwright/test";

test("full demo security workflow: login, scan, attack-path graph, findings triage, and comparison", async ({
  page,
}) => {
  await page.goto("/login");

  await page.getByLabel("Email").fill("admin@cloudsentinel.dev");
  await page.getByLabel("Password").fill("ChangeMe-DevOnly-123!");
  await page.getByRole("button", { name: "Sign In" }).click();

  await expect(page.getByRole("button", { name: "Sign Out" })).toBeVisible();

  // Trigger a Vulnerable Enterprise Demo scan from onboarding or top bar
  const scanVulnBtn = page.getByRole("button", { name: /Scan Demo: Vulnerable Enterprise/i });
  if (await scanVulnBtn.isVisible({ timeout: 4000 }).catch(() => false)) {
    await scanVulnBtn.click();
  } else {
    await page.getByRole("button", { name: "Run Demo Scan" }).click();
  }

  await expect(page.getByRole("heading", { name: "Security Posture Overview" })).toBeVisible({
    timeout: 15_000,
  });
  await expect(page.getByText("Findings by Severity")).toBeVisible();
  await expect(page.getByText("Top Exploitable Attack Paths")).toBeVisible();

  // Navigate to Attack Paths graph and inspect a path
  await page.getByRole("link", { name: "Attack Paths", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Attack Path Graph Explorer" })).toBeVisible();
  await page.getByRole("button", { name: /prod-analytics-db|prod-customer-pii-data/i }).first().click();
  await expect(page.getByText("Attack Path Analysis")).toBeVisible();
  await expect(page.getByText(/STEP 1:/)).toBeVisible();

  // Navigate to Findings, open a finding detail, inspect advisory remediation, and update triage status
  await page.getByRole("link", { name: "Findings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Security Findings" })).toBeVisible();
  await page.locator("tbody a").first().click();
  await expect(page.getByText("Supporting Evidence")).toBeVisible();
  await expect(page.getByText(/Advisory Only/)).toBeVisible();
  await page.getByRole("button", { name: "Terraform HCL" }).click();
  await page.getByLabel("Triage Status").selectOption("acknowledged");
  await expect(page.getByLabel("Triage Status")).toHaveValue("acknowledged");

  // Navigate to Inventory and open a resource detail drawer
  await page.getByRole("link", { name: "Inventory", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Resource Inventory" })).toBeVisible();
  await page.locator("tbody tr").first().click();
  await expect(page.getByText("Normalized Attributes")).toBeVisible();

  // Navigate to Scans & Compare, trigger Secure Baseline, and compare Vulnerable vs Secure
  await page.getByRole("link", { name: "Scans & Compare", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Scans & Environment Comparison" })).toBeVisible();
  const secureCard = page.locator("div", { hasText: "Demo: Secure Baseline" }).filter({
    has: page.getByRole("button", { name: "Run Scan" }),
  });
  await secureCard.last().getByRole("button", { name: "Run Scan" }).click();
  await expect(page.getByText("100.0").first()).toBeVisible();
});
