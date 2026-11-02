import {setTimeout as sleep} from 'node:timers/promises';
import fs from 'node:fs';
import puppeteer from 'puppeteer-core';

const outputDir = new URL('./output/', import.meta.url);

const browser = await puppeteer.launch({
  executablePath: '/usr/bin/chromium',
  headless: true,
  args: ['--no-sandbox', '--disable-dev-shm-usage'],
});
const page = await browser.newPage();
page.on('console', (msg) => console.log('page:', msg.type(), msg.text()));
page.on('pageerror', (err) => console.log('pageerror:', err.message));
await page.goto('http://localhost:9000/', {waitUntil: 'networkidle0', timeout: 60000});
await page.waitForSelector('#render');

const chosen = await page.evaluate(() => {
  const label = [...document.querySelectorAll('label')].find(
    (el) => el.textContent.trim() === 'exporter',
  );
  const select = label.parentElement.querySelector('select');
  const option = [...select.options].find((item) => item.textContent.includes('FFmpeg'));
  const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
  set.call(select, option.value);
  select.dispatchEvent(new Event('input', {bubbles: true}));
  select.dispatchEvent(new Event('change', {bubbles: true}));
  const rates = [...document.querySelectorAll('label')].filter(
    (el) => el.textContent.trim() === 'frame rate',
  );
  const fps = rates[1].parentElement.querySelector('input[type=number]');
  const setInput = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  setInput.call(fps, '30');
  fps.dispatchEvent(new Event('input', {bubbles: true}));
  fps.dispatchEvent(new Event('change', {bubbles: true}));
  return {exporter: select.selectedOptions[0].textContent, fps: fps.value};
});
console.log(chosen);
await sleep(300);
const before = Date.now();
await page.click('#render');

const dir = outputDir.pathname;
const mp4s = () =>
  fs.existsSync(dir)
    ? fs
        .readdirSync(dir)
        .filter((name) => name.endsWith('.mp4'))
        .map((name) => {
          const file = `${dir}${name}`;
          return {file, mtime: fs.statSync(file).mtimeMs, size: fs.statSync(file).size};
        })
    : [];
let stable = 0;
let last = -1;
while (Date.now() - before < 8 * 60 * 1000) {
  await sleep(1000);
  const button = await page.$eval('#render', (el) => el.textContent.trim());
  const fresh = mp4s().filter((item) => item.mtime >= before - 1000);
  const size = fresh.reduce((sum, item) => sum + item.size, 0);
  console.log(`${Math.round((Date.now() - before) / 1000)}s button=${button} bytes=${size}`);
  if (button === 'Render' && size > 10000 && size === last) {
    stable += 1;
    if (stable >= 1) break;
  } else {
    stable = 0;
  }
  last = size;
}
await browser.close();
const made = mp4s().sort((a, b) => b.mtime - a.mtime)[0];
if (!made || made.size < 10000) {
  throw new Error('render did not write an mp4');
}
const dest = `${dir}open-vault.mp4`;
if (made.file !== dest) fs.renameSync(made.file, dest);
console.log(dest);
