// One person in two organizations. Access changes on node 1, while the person uses
// nodes 2 and 3. See ../browser.sh.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chromium } from 'playwright-core'

const node = (n) => `http://127.0.0.1:1808${n}`
const PASSWORD = 'example password'
const SOON = 5_000 // "within seconds"
const browser = await chromium.launch()
const problems = []

async function open() {
  const page = await (await browser.newContext({ viewport: { width: 1200, height: 900 } })).newPage()
  page.setDefaultTimeout(15_000)
  page.on('pageerror', (e) => problems.push(`error in a page: ${e}`))
  page.on('console', (m) => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) problems.push(`console: ${m.text()}`) })
  return page
}

async function signIn(page, n, name) {
  await page.goto(node(n))
  await page.getByLabel('User name').fill(name)
  await page.getByLabel('Password').fill(PASSWORD)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.getByRole('heading', { name: /^(Overview|Organizations)$/ }).waitFor()
}

/** visit opens a link that was made or used on another node, which learns of it within a second.
 * Asking again and again would count as guessing. */
async function visit(page, link) {
  await new Promise((r) => setTimeout(r, 1_500))
  await page.goto(link)
}

/** api asks as the person in this page, whatever the page itself would offer. */
const api = (page, method, path, body) => page.evaluate(async ([method, path, body]) => {
  const res = await fetch('/api/' + path, { method, body: body && JSON.stringify(body), headers: body ? { 'Content-Type': 'application/json' } : {} })
  return { status: res.status, text: await res.text() }
}, [method, path, body])

/** may checks every kind of request in an organization. Role is none, viewer or admin. */
async function may(page, org, role) {
  const refused = role === 'viewer' ? 403 : 404
  for (const [method, path, body, needs] of [
    ['GET', 'overview', undefined, 'viewer'], ['GET', 'incidents', undefined, 'viewer'], ['GET', 'nodes', undefined, 'viewer'],
    ['GET', 'settings', undefined, 'admin'], ['GET', 'members', undefined, 'admin'], ['GET', 'audit', undefined, 'admin'],
    ['POST', 'edit', { secret: { name: 'story', value: 'example value' } }, 'admin'],
    ['POST', 'invitations', { role: 'admin', note: 'the story' }, 'admin'],
    ['DELETE', 'invitations/none', undefined, 'admin'],
  ]) {
    const { status, text } = await api(page, method, `organizations/${org}/${path}`, body)
    const allowed = role === 'admin' || role === needs
    // An invitation that does not exist is not a question of rights.
    const right = allowed ? status < 300 || path.endsWith('none') && status === 422 : status === refused
    assert.ok(right, `${method} ${org}/${path} as ${role}: ${status} ${text}`)
  }
}

/** sees waits until the switcher offers exactly these organizations. */
async function sees(page, ...names) {
  const start = Date.now()
  await page.waitForFunction((names) => {
    const list = [...document.querySelectorAll('header select[aria-label=Organization] option')].map((o) => o.textContent)
    const all = list.length ? list : [document.querySelector('header .bar > span')?.textContent]
    return JSON.stringify(all) === names
  }, JSON.stringify(names), { timeout: SOON })
  return Date.now() - start
}

const row = (page, name) => page.locator('.list li', { hasText: name })
async function confirm(page, name, button) {
  await row(page, name).getByRole('button', { name: button }).click()
}

async function restart(n) {
  execFileSync('docker', ['restart', '-t', '10', `wireping-pages-${n}`], { stdio: 'ignore' })
  for (let i = 0; ; i++) {
    const ok = await fetch(node(n) + '/api/me').then((r) => r.ok, () => false)
    if (ok) return
    assert.ok(i < 300, `node ${n} does not come back`)
    await new Promise((r) => setTimeout(r, 200))
  }
}

async function step(what, f) {
  const start = Date.now()
  const more = await f()
  console.log(`ok  ${what}${more ? `: ${more}` : ''} (${((Date.now() - start) / 1000).toFixed(1)} s)`)
}

const root = await open()
const ana = await open()
let vera = await open()
let third = await open()
let link = ''
try {
  await step('an admin of Acme Retail invites a viewer', async () => {
    await signIn(ana, 1, 'ana')
    await ana.getByRole('link', { name: 'Members' }).click()
    await ana.getByLabel('Who is it for?').fill('Vera')
    await ana.getByRole('button', { name: 'Create a link' }).click()
    link = await ana.getByLabel('Invitation link').inputValue()
  })
  await step('Vera creates the account on node 2, and sees only Acme Retail', async () => {
    await visit(vera, link.replace(node(1), node(2)))
    await vera.getByRole('heading', { name: 'Join Acme Retail' }).waitFor()
    await vera.getByLabel('User name').fill('vera')
    await vera.getByLabel('New password').fill(PASSWORD)
    await vera.getByLabel('The same again').fill(PASSWORD)
    await vera.getByRole('button', { name: 'Create my account' }).click()
    await vera.getByRole('heading', { name: 'Overview' }).waitFor()
    await sees(vera, 'Acme Retail')
    assert.equal(await vera.getByRole('link', { name: 'Settings' }).count(), 0)
    await may(vera, 'acme', 'viewer')
    await may(vera, 'globex', 'none')
    await vera.goto(node(2) + '/#/globex')
    await vera.getByRole('heading', { name: 'Not found' }).waitFor()
    await vera.goto(node(2) + '/#/acme')
    await vera.getByRole('heading', { name: 'Overview' }).waitFor()
  })
  await step('an admin of Acme Retail cannot give access to Globex', async () => {
    const { text } = await api(ana, 'GET', 'organizations/acme/members')
    const id = JSON.parse(text).members.find((m) => m.name === 'vera').id
    assert.equal((await api(ana, 'PUT', `organizations/globex/members/${id}`, { role: 'viewer', grant: true })).status, 404)
    assert.equal((await api(ana, 'PUT', `organizations/acme/members/${id}`, { role: 'admin', grant: true })).status, 403)
    assert.equal(await ana.getByRole('button', { name: 'Give access' }).count(), 0)
  })
  await step('a platform admin makes Vera an admin of Globex on node 1', async () => {
    await signIn(root, 1, 'root')
    await root.goto(node(1) + '/#/_platform/members')
    await confirm(root, 'vera', 'Give access')
    const dialog = root.getByRole('dialog')
    await dialog.getByLabel('Organization').selectOption({ label: 'Globex' })
    await dialog.getByLabel('Role').selectOption('admin')
    await dialog.getByRole('button', { name: 'Give access' }).click()
    const took = await sees(vera, 'Acme Retail', 'Globex')
    await row(root, 'vera').getByText('Acme Retail (viewer), Globex (admin)').waitFor()
    return `in Vera's open page on node 2 after ${took} ms`
  })
  const both = async (page, n, name) => {
    await page.getByLabel('Organization', { exact: true }).selectOption({ label: 'Globex' })
    await page.getByRole('link', { name: 'Add a check' }).click()
    await page.getByLabel('Name', { exact: true }).fill(name)
    await page.getByLabel('Address of the page').fill('https://shop.example.com/vera')
    await page.getByRole('button', { name: 'Save' }).click()
    await page.getByRole('link', { name }).waitFor()
    await may(page, 'globex', 'admin')
    await page.getByLabel('Organization', { exact: true }).selectOption({ label: 'Acme Retail' })
    await page.getByRole('link', { name: 'Checkout' }).waitFor()
    for (const link of ['Add a check', 'Settings', 'Members']) assert.equal(await page.getByRole('link', { name: link }).count(), 0)
    await page.goto(node(n) + '/#/acme/new')
    await page.getByRole('heading', { name: 'Not found' }).waitFor()
    await may(page, 'acme', 'viewer')
  }
  await step('Vera changes Globex, but still not Acme Retail', () => both(vera, 2, 'From node two'))
  await step('the same after a restart of node 2', async () => {
    await restart(2)
    vera = await open()
    await signIn(vera, 2, 'vera')
    await sees(vera, 'Acme Retail', 'Globex')
    await both(vera, 2, 'After a restart')
    await vera.goto(node(2) + '/#/acme')
  })
  await step('the same on node 3', async () => {
    await signIn(third, 3, 'vera')
    await both(third, 3, 'From node three')
    await third.goto(node(3) + '/#/globex')
    await third.getByRole('link', { name: 'From node three' }).waitFor()
  })
  await step('access to Globex is taken away on node 1', async () => {
    await root.goto(node(1) + '/#/globex/members')
    await confirm(root, 'vera', 'Remove')
    await root.getByRole('dialog').getByRole('button', { name: 'Remove' }).click()
    const took = await Promise.all([sees(vera, 'Acme Retail'), sees(third, 'Acme Retail')])
    return `gone after ${took[0]} ms on node 2, where Acme Retail was open, and ${took[1]} ms on node 3, where Globex was`
  })
  const only = async (page, n) => {
    await page.goto(node(n) + '/#/acme')
    await page.getByRole('link', { name: 'Checkout' }).waitFor()
    await may(page, 'acme', 'viewer')
    await may(page, 'globex', 'none')
  }
  await step('Acme Retail still works, without signing in again', async () => {
    await third.getByRole('heading', { name: 'Not found' }).waitFor()
    await Promise.all([only(vera, 2), only(third, 3)])
  })
  await step('and after a restart of node 3', async () => {
    await restart(3)
    third = await open()
    await signIn(third, 3, 'vera')
    await sees(third, 'Acme Retail')
    await only(third, 3)
  })
  await step('Vera joins Globex again with a link and the old account, signed out', async () => {
    await root.getByLabel('Who is it for?').fill('Vera')
    await root.getByRole('button', { name: 'Create a link' }).click()
    link = (await root.getByLabel('Invitation link').inputValue()).replace(node(1), node(3))
    const page = await open()
    await visit(page, link)
    await page.getByRole('heading', { name: 'Join Globex' }).waitFor()
    await page.getByRole('button', { name: 'Sign in and join with it' }).click()
    await page.getByLabel('User name').fill('vera')
    await page.getByLabel('Password').fill('not the password')
    await page.getByRole('button', { name: 'Sign in and join' }).click()
    await page.getByText('The user name or the password is wrong').waitFor()
    await page.getByLabel('Password').fill(PASSWORD)
    await page.getByRole('button', { name: 'Sign in and join' }).click()
    await page.getByRole('heading', { name: 'Overview' }).waitFor()
    await sees(page, 'Acme Retail', 'Globex')
    await may(page, 'globex', 'viewer')
    await may(page, 'acme', 'viewer')
    await visit(vera, link.replace(node(3), node(2)))
    await vera.getByText('this invitation is not valid').waitFor()
  })
  await step('somebody else who is signed in can sign out on the link first', async () => {
    await root.getByLabel('Who is it for?').fill('Zoe')
    await root.getByRole('button', { name: 'Create a link' }).click()
    await root.getByText('Send this link to Zoe.').waitFor()
    link = await root.getByLabel('Invitation link').inputValue()
    const page = await open()
    await signIn(page, 1, 'vic')
    await page.goto(link)
    await page.getByRole('button', { name: 'Join as vic' }).waitFor()
    await page.getByRole('button', { name: 'Sign out' }).click()
    await page.getByLabel('New password').waitFor()
    await page.getByRole('button', { name: 'Sign in and join with it' }).click()
    await page.getByLabel('User name').fill('vic')
    await page.getByLabel('Password').fill(PASSWORD)
    await page.getByRole('button', { name: 'Sign in and join' }).click()
    await sees(page, 'Acme Retail', 'Globex')
  })
  await step('the audit log tells all of it, and no secrets', async () => {
    await root.goto(node(1) + '/#/globex/audit')
    for (const text of ['gave vera access as admin', 'removed vera', 'joined as viewer, invited by root for Vera']) await root.getByText(text).first().waitFor()
    const { text } = await api(root, 'GET', 'organizations/_platform/audit')
    assert.ok(!text.includes('example value') && !text.includes(link.split('/').pop()))
  })
} catch (e) {
  problems.push(e.stack)
  for (const [name, page] of Object.entries({ root, ana, vera, third })) problems.push(`${name} at ${page.url()}: ${(await page.locator('body').innerText().catch(() => '')).slice(0, 400).replaceAll('\n', ' / ')}`)
}
await browser.close()
if (problems.length) {
  console.error(problems.join('\n'))
  process.exit(1)
}
console.log('ok  the whole story')
