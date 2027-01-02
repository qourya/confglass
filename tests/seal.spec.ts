import {expect,test, type Page} from '@playwright/test';
import {readFile} from 'node:fs/promises';
import {randomBytes} from 'node:crypto';
import {pathToFileURL} from 'node:url';

async function save(page:Page,label:string) {
  const event = page.waitForEvent('download');
  await page.getByText(label,{exact:true}).click();
  const file=await event;
  expect(await file.failure()).toBeNull();
  return readFile(await file.path());
}

test('a single HTML works offline from start across pages and sessions', async({context,page})=>{
  const network:string[]=[];
  await context.setOffline(true);
  context.on('request',r=>{if(!/^(file|blob|data):/.test(r.url())) network.push(r.resourceType());});
  async function standalone(p:Page){
    p.on('websocket',()=>network.push('socket'));
    p.on('pageerror',()=>network.push('error'));
    if (process.env.PORTABLE_IN_MEMORY) await p.setContent(await readFile('build/Confglass.html','utf8'));
    else await p.goto(pathToFileURL('build/Confglass.html').href);
    await p.getByRole('link',{name:'Encryption'}).click();
    await expect(p.getByRole('heading',{name:'Encryption'})).toBeVisible();
    await expect(p.getByText('Offline ready')).toBeVisible();
  }
  await standalone(page);
  const message = '  سلام 🌿\nsecond line  ';
  await page.getByLabel('Text to encrypt').fill(message);
  await page.getByText('Encrypt text',{exact:true}).click();
  await expect(page.locator('#glass-result')).toHaveValue(/^cg1\./);
  const token=await page.locator('#glass-result').inputValue();
  await page.close();
  const p=await context.newPage();
  await standalone(p);
  await p.getByRole('button',{name:'Decrypt',exact:true}).click();
  await p.getByLabel('Encrypted text').fill('NPVS');
  await p.getByText('Decrypt text',{exact:true}).click();
  await expect(p.getByRole('alert')).toContainText('Only text or files');
  await p.getByLabel('Encrypted text').fill(token);
  await p.getByText('Decrypt text',{exact:true}).click();
  await expect(p.locator('#glass-result')).toHaveValue(message);
  await p.getByRole('link',{name:'NPV opener'}).click();
  await expect(p.getByText('Choose file')).toBeVisible();
  await p.getByRole('link',{name:'Encryption'}).click();
  await expect(p.getByLabel('Text to encrypt')).toHaveValue('');
  expect(network).toEqual([]);
});

test('direct encryption page downloads a single HTML and restores binary files locally',async({page,context})=>{
  await page.setViewportSize({width:320,height:680});
  await page.goto('/confglass/seal/');
  await expect(page.getByText('Offline ready')).toBeVisible();
  const saving=page.waitForEvent('download');
  await page.getByRole('link',{name:'Download both tools for offline use'}).click();
  expect((await readFile(await (await saving).path())).equals(await readFile('build/Confglass.html'))).toBe(true);
  const requests:string[]=[];
  context.on('request',r=>{if(!/^(blob|data):/.test(r.url())) requests.push(r.resourceType());});
  await context.setOffline(true);
  await page.getByRole('button',{name:'File',exact:true}).click();
  const original=randomBytes(2048);
  const pick=(buffer:Buffer,name:string)=>page.locator('input[type=file]').setInputFiles({name,buffer,mimeType:'application/octet-stream'});
  await pick(original,'test.bin');
  const encrypted=await save(page,'Encrypt & download');
  expect(encrypted.includes(original)).toBe(false);
  await page.getByRole('button',{name:'Decrypt',exact:true}).click();
  await pick(Buffer.from('NPVS'),'original.cglass');
  await page.getByText('Decrypt & download').click();
  await expect(page.getByRole('alert')).toContainText('Only text or files');
  await pick(encrypted,'test.bin.cglass');
  expect((await save(page,'Decrypt & download')).equals(original)).toBe(true);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(320);
  expect(requests).toEqual([]);
});
