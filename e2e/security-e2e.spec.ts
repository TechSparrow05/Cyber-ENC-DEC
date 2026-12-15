import { expect, test } from '@playwright/test';

const GATEWAY_URL = 'http://localhost:4000';

test.describe('[CYBER ENC-DEC] Security E2E Suite', () => {
  test.beforeEach(async ({ request }) => {
    // Ensure localhost is not left quarantined between tests
    await request.post(`${GATEWAY_URL}/api/reset-quarantine`);
  });

  test('1. Baseline Green State (No Attack) & Operational Gateway Status', async ({
    page,
    request,
  }) => {
    await page.goto('/');

    const statusBox = page.getByTestId('security-status-box');
    await expect(statusBox).toBeVisible();
    await expect(statusBox).toHaveAttribute('data-security-state', 'SECURE');
    await expect(statusBox).toContainText('SECURED');
    await expect(statusBox.locator('.bg-emeraldSignal')).toBeVisible();

    const statusRes = await request.get(`${GATEWAY_URL}/api/status`);
    expect(statusRes.status()).toBe(200);
    const statusJson = await statusRes.json();
    expect(statusJson.status).toBe('OPERATIONAL');
  });

  test('2. Attack Spotted -> Red Attack Mode -> Recovery to Green', async ({
    page,
  }) => {
    await page.goto('/');

    const statusBox = page.getByTestId('security-status-box');
    await expect(statusBox).toHaveAttribute('data-security-state', 'SECURE');

    // Open Multi-Vector Attack Lab popover
    await page.getByTestId('attack-lab-toggle').click();
    const sqliBtn = page.getByTestId('attack-sqli');
    await expect(sqliBtn).toBeVisible();

    // Trigger SQL Injection attack and assert 403 ISOLATED from backend
    const [attackResponse] = await Promise.all([
      page.waitForResponse(
        (res) =>
          res.url().includes('/api/encrypt') && res.request().method() === 'POST'
      ),
      sqliBtn.click(),
    ]);

    expect(attackResponse.status()).toBe(403);
    const attackBody = await attackResponse.json();
    expect(attackBody.status).toBe('ISOLATED');

    // Assert UI flips to crimson ISOLATED state within 2 seconds
    await expect(statusBox).toHaveAttribute('data-security-state', 'ISOLATED', {
      timeout: 2000,
    });
    await expect(statusBox).toContainText('LOCKDOWN');

    // Release quarantine and assert recovery back to SECURE green state
    await page.getByTestId('release-quarantine').click();
    await expect(statusBox).toHaveAttribute('data-security-state', 'SECURE', {
      timeout: 3000,
    });
    await expect(statusBox).toContainText('SECURED');
  });

  test('3. Burn-After-Reading Secret Lifecycle', async ({ page }) => {
    await page.goto('/');

    const secretPayload = `e2e-burn-secret-${Date.now()}`;
    await page.getByRole('button', { name: 'Burn Secret' }).click();
    await page.locator('#burn-secret-input').fill(secretPayload);
    await page.getByRole('button', { name: 'Generate Burn Link' }).click();

    const linkLocator = page.locator('a[href*="/secret/"]');
    await expect(linkLocator).toBeVisible({ timeout: 10_000 });
    const shareHref = await linkLocator.getAttribute('href');
    expect(shareHref).toBeTruthy();

    // Navigate to the generated /secret/:id link
    await page.goto(shareHref!);
    await page.getByRole('button', { name: 'Decrypt & Destroy Secret' }).click();

    // Verify exact plaintext appears
    await expect(page.getByText(secretPayload)).toBeVisible({ timeout: 5000 });

    // Reload, attempt decryption again, and assert 410 Permanently Purged state
    await page.reload();
    const [purgedRes] = await Promise.all([
      page.waitForResponse((res) => res.url().includes('/api/secrets/')),
      page.getByRole('button', { name: 'Decrypt & Destroy Secret' }).click(),
    ]);
    expect(purgedRes.status()).toBe(410);
    await expect(
      page.getByText('410 — Secret Permanently Purged')
    ).toBeVisible({ timeout: 5000 });
  });

  test('4. JWT Revocation Sandbox & Optional Reverse Proxy Shield', async ({
    page,
    request,
  }) => {
    await page.goto('/');

    await page.getByRole('button', { name: 'JWT Sandbox' }).click();
    await page.getByRole('button', { name: '1. Mint Test Token' }).click();
    await expect(page.getByText('BEARER_JWT:')).toBeVisible({ timeout: 5000 });

    // Authorized ping -> 200 AUTHORIZED
    await page.getByRole('button', { name: '2. Call Protected API' }).click();
    await expect(page.getByText('HTTP 200 — AUTHORIZED')).toBeVisible({
      timeout: 5000,
    });

    // Revoke token -> re-calling shows 401 REVOKED
    await page.getByRole('button', { name: '3. Revoke Token' }).click();
    await page.getByRole('button', { name: '2. Call Protected API' }).click();
    await expect(page.getByText('HTTP 401 — REVOKED')).toBeVisible({
      timeout: 5000,
    });

    // Conditional Reverse Proxy Shield check when CLIENT_ORIGIN_URL is configured
    const statusRes = await request.get(`${GATEWAY_URL}/api/status`);
    const statusJson = await statusRes.json();
    if (statusJson.proxyShield === 'ACTIVE') {
      const okProxy = await request.get(`${GATEWAY_URL}/client-api/todos/1`);
      expect(okProxy.status()).toBe(200);

      const blockedProxy = await request.get(
        `${GATEWAY_URL}/client-api/todos/1?q=SELECT%20*%20FROM%20users`
      );
      expect(blockedProxy.status()).toBe(403);
      await request.post(`${GATEWAY_URL}/api/reset-quarantine`);
    }
  });

  test('5. Endpoint Agent Release Info & User Report Request (API-to-SSE)', async ({
    request,
  }) => {
    const releaseRes = await request.get(`${GATEWAY_URL}/api/agent/release-info`);
    expect(releaseRes.status()).toBe(200);
    const releaseJson = await releaseRes.json();
    expect(releaseJson.available).toBe(true);
    expect(releaseJson.sha256).toMatch(/^[a-f0-9]{64}$/i);

    const reportRes = await request.post(`${GATEWAY_URL}/api/reports/request`, {
      data: {
        email: 'e2e-qa@cyber-enc-dec.local',
        nodeLabel: 'E2E-TEST-NODE',
        filterPhase: 'ALL',
      },
    });
    expect(reportRes.ok()).toBe(true);
    const reportJson = await reportRes.json();
    expect(reportJson.status).toBe('PENDING');
    expect(reportJson.id).toBeTruthy();
  });
});
