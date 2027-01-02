import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { randomUUID } from 'node:crypto';
import { fixture, recipientFixture, sample } from './fixtures';

const portable = pathToFileURL('build/Confglass.html').href;
const choose = (page: Page, buffer: Buffer, name = 'test.npvs') =>
  page.locator('input[type=file]').setInputFiles({ name, mimeType: 'application/octet-stream', buffer });
async function save(page: Page, button: string) {
  const downloading = page.waitForEvent('download');
  await page.getByRole('button', { name: button, exact: true }).click();
  const file = await downloading;
  expect(await file.failure()).toBeNull();
  return readFile(await file.path());
}

for (const mode of ['online', 'offline', 'portable', 'pages']) {
  test(mode + ' · create and reopen both exports with no outbound requests', async ({ page,context }) => {
    const network: string[] = [];
    const problems: string[] = [];
    let ready = false;
    context.on('request', r => {
      if (r.url().startsWith('blob:') || r.url().startsWith('data:')) return;
      const host = 'http://127.0.0.1:4173/';
      const allowed = mode === 'portable' ? r.url() === portable
        : mode === 'pages' ? r.url() === host + 'confglass/'
        : r.url().startsWith(host);
      if (ready || !allowed) {
        network.push(r.resourceType());
      }
    });
    page.on('websocket', () => network.push('websocket'));
    page.on('pageerror', e => problems.push(e.name));
    page.on('console', e => { if (e.type() === 'error') problems.push('console error'); });
    await page.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', e => console.error(e.violatedDirective));
    });
    if (mode === 'portable') await context.setOffline(true);
    if (mode === 'portable' && process.env.PORTABLE_IN_MEMORY) {
      // Managed browsers can prohibit all file: navigation. Exercise the standalone
      // document with no server and the network disabled from the start.
      await page.setContent(await readFile('build/Confglass.html', 'utf8'));
    } else {
      await page.goto(mode === 'portable' ? portable : mode === 'pages' ? '/confglass/' : '/');
    }
    await expect(page.getByText('Offline ready')).toBeVisible();
    await page.evaluate(() => document.fonts.ready.then(() => true));
    ready = true;
    if (mode === 'offline' || mode === 'pages') await context.setOffline(true);
    const password = '  ' + randomUUID() + '  ';
    const data = JSON.stringify({ ...sample, marker: randomUUID(), label: '<img src="https://demo.invalid/">' });
    await page.getByRole('button',{name:'Create file',exact:true}).click();
    await page.getByText('Use example').click();
    await expect(page.getByLabel('Configuration JSON')).toHaveValue(/example\.invalid/);
    await page.getByLabel('Configuration JSON').fill(data);
    const plain = await save(page, 'Download .npvs');
    expect(plain.subarray(0,6).toString()).toBe('NPVO1\n');
    await page.getByLabel('Protect with a password').check();
    await page.getByLabel('New password').fill(password);
    const ciphertext = await save(page,'Download .npvs');
    expect(ciphertext.subarray(0,5).toString()).toBe('NPVS\x01');
    expect(ciphertext.includes(password)).toBe(false);
    await page.getByLabel('New password').fill(password);
    const second = await save(page,'Download .npvs');
    expect(second.equals(ciphertext)).toBe(false);
    await page.getByRole('button', {name: 'Open file',exact:true}).click();
    await choose(page, ciphertext);
    await page.getByLabel('Creator password').fill('wrong');
    await page.getByRole('button', {name: 'Open with password'}).click();
    await expect(page.getByRole('alert')).toContainText('Incorrect');
    await expect(page.locator('textarea')).toHaveCount(0);
    await page.getByLabel('Creator password').fill(password);
    await page.getByLabel('Creator password').press('Enter');
    await expect(page.getByText(/Creator signature unverified/)).toBeVisible();
    expect(JSON.parse((await save(page,'Download JSON')).toString())).toEqual(JSON.parse(data));
    await page.getByLabel('Clear file').click();
    await choose(page,plain);
    await expect(page.getByText('1 configuration', {exact:true})).toBeVisible();
    await page.getByText('Edit & export').click();
    expect(JSON.parse(await page.getByLabel('Configuration JSON').inputValue())).toEqual(JSON.parse(data));
    await page.getByText('Clear all').click();
    await page.getByLabel('Use dark theme').click();
    await page.getByText('File compatibility').click();
    await page.evaluate(() => {
      window.dispatchEvent(new Event('focus'));
      document.dispatchEvent(new Event('visibilitychange'));
      if (location.protocol === 'http:' && (localStorage.length || sessionStorage.length)) throw Error('persistent storage');
    });
    await page.waitForTimeout(250);
    expect(network).toEqual([]);
    expect(problems).toEqual([]);
  });
}

test('locked, malformed and unsupported files get distinct messages', async ({page}) => {
  await page.goto('/');
  await expect(page.getByText('Offline ready')).toBeVisible();
  for (const [text, message] of [['NPVT1','application key'], ['NPVS\x06','unsupported'],
    ['NPVS\x01', 'incomplete'], ['NPVO1{','JSON syntax'], ['abc','no recognized']]) {
    await choose(page,Buffer.from(text),'test.npvt');
    await expect(page.getByRole('alert')).toContainText(message);
    await page.getByLabel('Clear file').click();
  }
  await choose(page, Buffer.alloc(1024*1024+1));
  await expect(page.getByRole('alert')).toContainText('1 MiB');
});

test('mobile layout and v5 import while disconnected', async ({page,context}) => {
  await page.setViewportSize({ width: 320, height: 650 });
  await page.goto('/');
  await expect(page.getByText('Offline ready')).toBeVisible();
  await context.setOffline(true);
  const pass = randomUUID();
  await choose(page, fixture(5,pass), 'a'.repeat(100)+'.npvs');
  await page.getByLabel('Creator password').fill(pass);
  await page.getByRole('button', {name:'Open with password'}).click();
  await expect(page.locator('#result')).toHaveValue(/demo\.invalid/);
  await expect(page.getByText(/NPVS v5/).first()).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});

test('an application-key export explains the lock and never prompts for a password', async ({page, context}) => {
  await page.goto('/');
  await expect(page.getByText('Offline ready')).toBeVisible();
  await context.setOffline(true);
  const synthetic = fixture(5, randomUUID());
  synthetic[9 + 50] = 2;
  await choose(page, synthetic);
  await expect(page.getByRole('status')).toContainText('Application key required');
  await expect(page.getByRole('status')).toContainText('no creator password option');
  await expect(page.locator('input[type=password],textarea')).toHaveCount(0);
  const picking = page.waitForEvent('filechooser');
  await page.getByText('Choose another file').click();
  const chooser = await picking;
  await chooser.setFiles({name: 'new.npvs', mimeType: 'application/octet-stream',
    buffer: Buffer.from('NPVO1\n' + JSON.stringify(sample))});
  await expect(page.locator('#result')).toHaveValue(/demo\.invalid/);
  await expect(page.getByText('Application key required')).toHaveCount(0);
});

for (const offline of [false,true]) {
  test((offline ? 'offline' : 'online') + ' · v1 and v5 recipient keys and issuer pointers stay local', async ({page,context}) => {
    await page.setViewportSize({width:320,height:680});
    await page.goto('/confglass/');
    await expect(page.getByText('Offline ready')).toBeVisible();
    const events: string[] = [];
    context.on('request', r => { if (!/^(blob|data):/.test(r.url())) events.push(r.resourceType()); });
    page.on('websocket', () => events.push('websocket'));
    page.on('console', e => {
      // Chromium itself reports a diagnostic for masked inputs outside forms.
      if (String(e.type()) === 'verbose' && e.text().startsWith('[DOM] Password field is not contained in a form')) return;
      events.push(e.type());
    });
    page.on('pageerror', () => events.push('pageerror'));
    await page.evaluate(() => document.addEventListener('securitypolicyviolation', () => console.error('CSP')));
    if (offline) await context.setOffline(true);
    const {file,keys} = recipientFixture();
    const recipient = keys[1];
    await choose(page,file);
    const keyField = page.getByLabel('Recipient private key');
    await expect(keyField).toHaveAttribute('type','password');
    await expect(keyField).toBeFocused();
    await keyField.fill(recipientFixture().keys[0].secret);
    await page.getByText('Open with key').click();
    await expect(page.getByRole('alert')).toContainText('does not match');
    await expect(keyField).toHaveValue('');
    await expect(page.locator('textarea')).toHaveCount(0);
    await keyField.fill(recipient.pkcs8);
    await keyField.press('Enter');
    await expect(page.getByText(/Signature verified/)).toBeVisible();
    await expect(keyField).toHaveCount(0);
    await page.getByText('Edit & export').click();
    await expect(page.getByRole('radio',{name:'Recipient key'})).toBeChecked();
    const publicKey = page.getByLabel('Recipient public key');
    await expect(publicKey).toHaveValue('');
    await publicKey.fill(recipient.publicKey);
    await page.getByLabel('Protect with a password').check();
    await expect(page.getByLabel('New password')).toHaveValue('');
    await page.getByRole('radio',{name:'Recipient key'}).check();
    await publicKey.fill(recipient.publicKey);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
    const created = await save(page,'Download .npvs');
    await page.getByRole('button',{name:'Open file',exact:true}).click();
    await choose(page,created);
    await keyField.fill(recipient.secret);
    await keyField.press('Enter');
    expect(JSON.parse((await save(page,'Download JSON')).toString())).toEqual(sample);
    await page.getByLabel('Clear file').click();
    const compact = recipientFixture({compact:true});
    await choose(page,compact.file);
    await keyField.fill(compact.keys[1].pem.replaceAll('\n',''));
    await keyField.press('Enter');
    await expect(page.getByText(/Recipient key accepted. Creator signature unverified/)).toBeVisible();
    await expect(page.locator('#result')).toHaveValue(/demo\.invalid/);
    await page.getByLabel('Clear file').click();
    const restricted = recipientFixture({compact:true,restrictions:{onlyMobileNetwork:true}});
    await choose(page,restricted.file);
    await keyField.fill(restricted.keys[0].secret);
    await keyField.press('Enter');
    await expect(page.getByRole('alert')).toContainText('usage restrictions');
    await expect(keyField).toHaveCount(0);
    await page.getByLabel('Clear file').click();
    const issuer = recipientFixture({issuer:true});
    await choose(page,issuer.file);
    await keyField.fill(issuer.keys[0].secret);
    await keyField.press('Enter');
    await expect(page.getByRole('alert')).toContainText('No connection was made');
    await expect(page.locator('input[type=password],textarea')).toHaveCount(0);
    await page.getByRole('button',{name:'Create file',exact:true}).click();
    await page.getByLabel('Configuration JSON').fill('{"kind":"v2-issuer"}');
    await page.getByRole('radio',{name:'Recipient key'}).check();
    await publicKey.fill(recipient.publicKey);
    await page.getByText('Download .npvs').click();
    await expect(page.getByRole('alert')).toContainText('retired issuer');
    await expect(page.getByRole('radio',{name:'Recipient key'})).toBeChecked();
    await expect(publicKey).toHaveValue('');
    expect(await page.evaluate(() => sessionStorage.length + localStorage.length)).toBe(0);
    expect(events).toEqual([]);
  });
}
