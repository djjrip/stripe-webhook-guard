import { StripeWebhookGuard } from '../src/index.js';
import * as crypto from 'crypto';
import * as assert from 'assert';

async function runTests() {
  console.log('🧪 Starting StripeWebhookGuard test suite...');

  const secret = 'whsec_test_suite_secret_key_12345';
  const guard = new StripeWebhookGuard({ webhookSecret: secret });

  let processedCount = 0;
  guard.on('payment_intent.succeeded', async (event) => {
    processedCount++;
  });

  const payload = JSON.stringify({
    id: 'evt_test_123456789',
    type: 'payment_intent.succeeded',
    created: Math.floor(Date.now() / 1000),
    data: {
      object: {
        id: 'pi_test_123',
        amount: 5000,
        currency: 'usd'
      }
    }
  });

  const timestamp = Math.floor(Date.now() / 1000);
  const signature = crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.${payload}`, 'utf8')
    .digest('hex');
  const header = `t=${timestamp},v1=${signature}`;

  // Test 1: First valid execution
  const res1 = await guard.processEvent(payload, header);
  assert.strictEqual(res1.status, 'PROCESSED', 'Expected first event to be PROCESSED');
  assert.strictEqual(processedCount, 1, 'Expected handler to run exactly once');
  console.log('✅ Test 1 Passed: Valid event processed successfully.');

  // Test 2: Replay / Duplicate suppression
  const res2 = await guard.processEvent(payload, header);
  assert.strictEqual(res2.status, 'DUPLICATE_IGNORED', 'Expected duplicate event to be DUPLICATE_IGNORED');
  assert.strictEqual(processedCount, 1, 'Handler MUST NOT run again on duplicate');
  console.log('✅ Test 2 Passed: Duplicate webhook replay suppressed without duplicate execution.');

  // Test 3: Invalid signature rejection
  const invalidHeader = `t=${timestamp},v1=deadbeef00000000000000000000000000000000000000000000000000000000`;
  const res3 = await guard.processEvent(payload, invalidHeader);
  assert.strictEqual(res3.status, 'SIGNATURE_FAILED', 'Expected invalid signature to fail');
  console.log('✅ Test 3 Passed: Tampered/invalid HMAC signature rejected.');

  // Test 4: WebhookAuditor AST scanner on vulnerable vs remediated fixtures
  const auditor = new (await import('../src/auditor.js')).WebhookAuditor();
  const vulnReport = auditor.auditPath('tests/fixtures/vulnerable-webhook.ts');
  assert.strictEqual(vulnReport.status, 'FAIL', 'Expected vulnerable fixture to fail audit');
  assert.strictEqual(vulnReport.criticalIssues, 2, 'Expected 2 critical flaws detected');
  
  const remediatedReport = auditor.auditPath('tests/fixtures/remediated-webhook.ts');
  assert.strictEqual(remediatedReport.status, 'PASS', 'Expected remediated fixture to pass audit');
  assert.strictEqual(remediatedReport.overallScore, 100, 'Expected remediated fixture to score 100/100');
  console.log('✅ Test 4 Passed: WebhookAuditor AST scanner accurately validates vulnerable vs remediated fixtures.');

  // Test 5: WebhookAuditor AST scanner on Next.js App Router fixtures
  const nextVulnReport = auditor.auditPath('tests/fixtures/vulnerable-nextjs-webhook.ts');
  assert.strictEqual(nextVulnReport.status, 'FAIL', 'Expected vulnerable Next.js fixture to fail audit');
  assert.strictEqual(nextVulnReport.findings.some(f => f.id === 'NEXTJS_RAW_BODY_PARSED'), true, 'Expected NEXTJS_RAW_BODY_PARSED finding');
  
  const nextRemediatedReport = auditor.auditPath('tests/fixtures/remediated-nextjs-webhook.ts');
  assert.strictEqual(nextRemediatedReport.status, 'PASS', 'Expected remediated Next.js fixture to pass audit');
  assert.strictEqual(nextRemediatedReport.overallScore, 100, 'Expected remediated Next.js fixture to score 100/100');
  console.log('✅ Test 5 Passed: WebhookAuditor AST scanner validates Next.js App Router webhook handlers.');

  // Test 6: Failed event releases lock so Stripe retries can succeed
  let retryAttempts = 0;
  guard.on('invoice.payment_failed', async () => {
    retryAttempts++;
    if (retryAttempts === 1) {
      throw new Error('Transient downstream error');
    }
  });
  const retryPayload = JSON.stringify({
    id: 'evt_retry_after_failure_1',
    type: 'invoice.payment_failed',
    created: timestamp,
    data: { object: { id: 'in_test_1' } }
  });
  const retrySig = crypto.createHmac('sha256', secret).update(`${timestamp}.${retryPayload}`, 'utf8').digest('hex');
  const retryHeader = `t=${timestamp},v1=${retrySig}`;
  const failRes = await guard.processEvent(retryPayload, retryHeader);
  assert.strictEqual(failRes.status, 'HANDLER_ERROR', 'Expected first attempt to return HANDLER_ERROR');
  const retryRes = await guard.processEvent(retryPayload, retryHeader);
  assert.strictEqual(retryRes.status, 'PROCESSED', 'Expected retry after FAILED to succeed immediately');
  assert.strictEqual(retryAttempts, 2, 'Expected handler to run twice across failure and retry');
  console.log('✅ Test 6 Passed: Failed event releases idempotency lock for immediate retry.');

  // Test 7: Missing or empty signature header fails closed when webhookSecret is configured
  const missingSigPayload = JSON.stringify({
    id: 'evt_missing_sig_1',
    type: 'payment_intent.succeeded',
    created: timestamp,
    data: { object: { id: 'pi_missing_sig_1' } }
  });
  const countBeforeMissingSig = processedCount;
  const missingRes = await guard.processEvent(missingSigPayload);
  assert.strictEqual(missingRes.status, 'SIGNATURE_FAILED', 'Expected omitted signature header to fail closed');
  const emptyRes = await guard.processEvent(missingSigPayload, '   ');
  assert.strictEqual(emptyRes.status, 'SIGNATURE_FAILED', 'Expected blank signature header to fail closed');
  assert.strictEqual(processedCount, countBeforeMissingSig, 'Handler MUST NOT run when signature header is missing or blank');
  console.log('✅ Test 7 Passed: Missing or blank signature header fails closed.');

  // Test 8: Multi-v1 rotation resilience + duplicate timestamp + oversized header hardening
  const rotPayload = JSON.stringify({
    id: 'evt_rot_1',
    type: 'checkout.session.completed',
    created: timestamp,
    data: { object: { id: 'cs_rot_1' } }
  });
  const rotValidSig = crypto.createHmac('sha256', secret).update(`${timestamp}.${rotPayload}`, 'utf8').digest('hex');
  const rotHeader = `t=${timestamp},v1=not-valid-hex,v1=deadbeef,v1=${rotValidSig}`;
  const rotRes = await guard.processEvent(rotPayload, rotHeader);
  assert.strictEqual(rotRes.status, 'PROCESSED', 'Expected valid v1 tag to pass even when earlier rotated v1 tag is malformed');
  const dupTimestampHeader = `t=${timestamp},t=${timestamp},v1=${rotValidSig}`;
  assert.strictEqual(guard.verifySignature(rotPayload, dupTimestampHeader), false, 'Expected duplicate t= timestamps to be rejected');
  const hugeHeader = `t=${timestamp},v1=${'a'.repeat(5000)}`;
  assert.strictEqual(guard.verifySignature(rotPayload, hugeHeader), false, 'Expected oversized signature header to be rejected');
  console.log('✅ Test 8 Passed: Multi-v1 rotation, duplicate timestamp, and header length hardening verified.');

  console.log('🎉 ALL TESTS PASSED SUCCESSFULLY (8/8)!');
}

runTests().catch(err => {
  console.error('❌ Test failed:', err);
  process.exit(1);
});
