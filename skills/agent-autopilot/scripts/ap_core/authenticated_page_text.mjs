// Render a login-gated SPA page in headless Chrome and print its visible text to stdout.
// usage: node authenticated_page_text.mjs <page-url> <credentials-file> <playwright-package-dir> <chrome-path> <path-prefixes-json>
// The credentials file is key=value lines (url=, email=, password=); the password is read here and never put in argv.
// Credentials are only ever typed into the origin named by `url=` in that file, and only for a page on that same origin.
import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const [pageUrl, credFile, pwDir, chromePath, prefixesJson] = process.argv.slice(2)
if (!pageUrl || !credFile || !pwDir) {
  console.error('usage: authenticated_page_text.mjs <page-url> <credentials-file> <playwright-package-dir> <chrome-path>')
  process.exit(2)
}

const kv = Object.fromEntries(
  readFileSync(credFile, 'utf8')
    .split('\n')
    .filter((l) => l && !l.startsWith('#') && l.includes('='))
    .map((l) => {
      const i = l.indexOf('=')
      return [l.slice(0, i).trim(), l.slice(i + 1).trim()]
    }),
)
const target = new URL(pageUrl)
const home = new URL(kv.url || '')
let prefixes = []
try {
  prefixes = JSON.parse(prefixesJson || '[]')
} catch {}
if (!Array.isArray(prefixes) || prefixes.length === 0 || !prefixes.every((x) => typeof x === 'string' && x.startsWith('/'))) {
  console.error('refusing: a non-empty path-prefix allowlist is required')
  process.exit(3)
}
if (!prefixes.some((x) => target.pathname.startsWith(x)) || target.pathname.split('/').includes('..')) {
  console.error(`refusing: ${target.pathname} is outside the allowed path prefixes`)
  process.exit(3)
}
if (target.protocol !== 'https:' || target.origin !== home.origin) {
  console.error(`refusing: ${target.origin} is not the credential origin ${home.origin}`)
  process.exit(3)
}
if (!kv.email || !kv.password) {
  console.error('credentials file lacks email/password')
  process.exit(3)
}

const require = createRequire(join(pwDir, 'package.json'))
const { chromium } = require('playwright')
const browser = await chromium.launch({ executablePath: chromePath || '/usr/bin/google-chrome', headless: true })
try {
  const context = await browser.newContext({ locale: 'zh-CN' })
  const page = await context.newPage()
  const onOrigin = () => new URL(page.url()).origin === home.origin
  // Never let a top-level navigation (redirect, delayed location change, form action) leave the credential origin.
  await context.route('**/*', (route) => {
    const req = route.request()
    if (req.isNavigationRequest() && req.frame() === page.mainFrame() && new URL(req.url()).origin !== home.origin) {
      return route.abort()
    }
    return route.continue()
  })
  await page.goto(`${home.origin}/login`, { waitUntil: 'domcontentloaded', timeout: 45000 })
  if (!onOrigin()) throw new Error('login page is not on the credential origin')
  await page.locator('input[type=email],input[name=email],input[autocomplete=username]').first().fill(kv.email, { timeout: 20000 })
  if (!onOrigin()) throw new Error('left the credential origin before typing the password')
  await page.locator('input[type=password]').first().fill(kv.password, { timeout: 20000 })
  if (!onOrigin()) throw new Error('left the credential origin before submitting')
  await page.keyboard.press('Enter')
  await page.waitForURL((u) => !u.pathname.startsWith('/login'), { timeout: 30000 })
  // Let the SPA finish persisting the session before a full navigation, or the next page loads logged out.
  await page.waitForLoadState('domcontentloaded')
  await page.waitForTimeout(4000)
  const read = async () => {
    await page.goto(target.href, { waitUntil: 'domcontentloaded', timeout: 45000 })
    if (new URL(page.url()).origin !== home.origin) throw new Error('navigated off the credential origin')
    await page.waitForTimeout(6000)
    if (!onOrigin()) throw new Error('page is no longer on the credential origin')
    const main = page.locator('main').first()
    return ((await main.count()) ? await main.innerText() : await page.locator('body').innerText()).replace(/\n{3,}/g, '\n\n').trim()
  }
  let text = await read()
  if (/登录已过期|session expired|please sign in/i.test(text) && text.length < 200) text = await read()
  if (/登录已过期|session expired|please sign in/i.test(text) && text.length < 200) throw new Error('page still shows a logged-out state after login')
  process.stdout.write(text)
} catch (e) {
  // Playwright errors carry a call log that can echo the typed values: first line only, credentials redacted.
  let msg = String(e && e.message ? e.message : e).split('\n')[0]
  for (const secret of [kv.password, kv.email]) if (secret) msg = msg.split(secret).join('***')
  console.error(msg.slice(0, 200))
  process.exitCode = 1
} finally {
  await browser.close()
}
