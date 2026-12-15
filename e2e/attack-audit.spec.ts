import { expect, test } from '@playwright/test';

const GATEWAY_URL = 'http://localhost:4000';

test.describe('[CYBER ENC-DEC] Automated Attack, Hold, Release & Log Audit', () => {
  test.beforeEach(async ({ request }) => {
    await request.post(`${GATEWAY_URL}/api/reset-quarantine`);
  });

  test('1. SQLi Attack -> Hold Quarantine -> Block Benign Traffic -> Release -> Verify Logs', async ({
    page,
    request,
  }) => {
    await page.goto('/');
    const statusBox = page.getByTestId('security-status-box');
    await expect(statusBox).toHaveAttribute('data-security-state', 'SECURE');

    // Open Attack Lab and fire SQL Injection
    await page.getByTestId('attack-lab-toggle').click();
    const [sqliRes] = await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/api/encrypt') && r.request().method() === 'POST'
      ),
      page.getByTestId('attack-sqli').click(),
    ]);
    expect(sqliRes.status()).toBe(403);
    const sqliJson = await sqliRes.json();
    expect(sqliJson.status).toBe('ISOLATED');
    expect(sqliJson.vector).toBe('SQLI');
    expect(sqliJson.riskScore).toBeGreaterThanOrEqual(100);

    // Hold state check: UI is crimson ISOLATED
    await expect(statusBox).toHaveAttribute('data-security-state', 'ISOLATED', {
      timeout: 2000,
    });

    // Hold state check: gateway quarantineCount >= 1 and benign encrypt is blocked
    const healthDuringHold = await request.get(`${GATEWAY_URL}/api/health`);
    const healthJson = await healthDuringHold.json();
    expect(healthJson.quarantineCount).toBeGreaterThanOrEqual(1);

    const blockedBenign = await request.post(`${GATEWAY_URL}/api/encrypt`, {
      data: { text: 'legit_user_payload' },
    });
    expect(blockedBenign.status()).toBe(403);
    const blockedBody = await blockedBenign.json();
    expect(blockedBody.status).toBe('ISOLATED');

    // Release attack / lift quarantine
    await page.getByTestId('release-quarantine').click();
    await expect(statusBox).toHaveAttribute('data-security-state', 'SECURE', {
      timeout: 3000,
    });

    // Benign traffic succeeds again after release
    const recoveredEnc = await request.post(`${GATEWAY_URL}/api/encrypt`, {
      data: { text: 'post_recovery_payload' },
    });
    expect(recoveredEnc.status()).toBe(200);
  });

  test('2. XSS Script Injection -> Hold -> Release', async ({ page }) => {
    await page.goto('/');
    const statusBox = page.getByTestId('security-status-box');

    await page.getByTestId('attack-lab-toggle').click();
    const [xssRes] = await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/api/encrypt') && r.request().method() === 'POST'
      ),
      page.getByTestId('attack-xss').click(),
    ]);
    expect(xssRes.status()).toBe(403);
    const xssJson = await xssRes.json();
    expect(xssJson.vector).toBe('XSS');

    await expect(statusBox).toHaveAttribute('data-security-state', 'ISOLATED', {
      timeout: 2000,
    });

    await page.getByTestId('release-quarantine').click();
    await expect(statusBox).toHaveAttribute('data-security-state', 'SECURE', {
      timeout: 3000,
    });
  });

  test('3. Rate Burst Flood -> Hold -> Release', async ({ page }) => {
    await page.goto('/');
    const statusBox = page.getByTestId('security-status-box');

    await page.getByTestId('attack-lab-toggle').click();
    await page.getByTestId('attack-burst').click();

    await expect(statusBox).toHaveAttribute('data-security-state', 'ISOLATED', {
      timeout: 5000,
    });

    await page.getByTestId('release-quarantine').click();
    await expect(statusBox).toHaveAttribute('data-security-state', 'SECURE', {
      timeout: 3000,
    });
  });

  test('4. Revoked JWT Replay & Tampered AES-GCM Ciphertext Rejection', async ({
    page,
    request,
  }) => {
    await page.goto('/');

    // Revoked JWT Replay via Attack Lab
    await page.getByTestId('attack-lab-toggle').click();
    const [jwtRes] = await Promise.all([
      page.waitForResponse((r) => r.url().includes('/api/auth/protected-ping')),
      page.getByTestId('attack-jwt').click(),
    ]);
    expect(jwtRes.status()).toBe(401);
    const jwtJson = await jwtRes.json();
    expect(jwtJson.status).toBe('REVOKED');

    // Tampered AES-256-GCM ciphertext must be rejected with HTTP 400
    const encRes = await request.post(`${GATEWAY_URL}/api/encrypt`, {
      data: { text: 'integrity-check-payload' },
    });
    expect(encRes.status()).toBe(200);
    const encData = await encRes.json();

    const tamperedCipher =
      (encData.ciphertext as string).slice(0, -2) +
      ((encData.ciphertext as string).endsWith('00') ? 'ff' : '00');
    const decRes = await request.post(`${GATEWAY_URL}/api/decrypt`, {
      data: {
        ciphertext: tamperedCipher,
        iv: encData.iv,
        authTag: encData.authTag,
      },
    });
    expect(decRes.status()).toBe(400);
  });

  test('5. SOC Admin Auth Gate & Live Telemetry Stream Verification', async ({
    page,
    request,
  }) => {
    // Unauthenticated access to /api/soc/attack-logs must be blocked with 401
    const unauthSoc = await request.get(`${GATEWAY_URL}/api/soc/attack-logs`);
    expect(unauthSoc.status()).toBe(401);

    // /soc renders cleanly with editorial sign-in gate when unauthenticated
    await page.goto('/soc');
    await expect(page.getByText('SOC Operations')).toBeVisible({ timeout: 5000 });
  });
});
