// Apex Minds Ug server: logins, permissions and shared records.
const OWNER_KEY = {"kty":"EC","crv":"P-256","x":"Vd8O7xulJcw6_JEh5AZIwFlIt8ilhrOtNpIhZ83IaQI","y":"igcBHn3g5LXXo9UiDA7fMtDlH1txaIsp-Yp-o8Z4bZY"};
const enc = new TextEncoder();
const hex = (b: ArrayBuffer | Uint8Array) => [...new Uint8Array(b as ArrayBuffer)].map(x => x.toString(16).padStart(2, '0')).join('');
const random = (n: number) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async (t: string) => hex(await crypto.subtle.digest('SHA-256', enc.encode(t)));
async function pwHash(pw: string, salt: string) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 100000 }, key, 256));
}
class Fail extends Error { status: number; constructor(m: string, s = 400) { super(m); this.status = s; } }
const low = (s: any) => String(s ?? '').trim().toLowerCase();
const up = (s: any) => String(s ?? '').trim().toUpperCase();
const today = () => new Date(Date.now() + 3 * 3600e3).toISOString().slice(0, 10); // Uganda time
const COL: any = { teacher: 'teachers', student: 'students', office: 'staff' };
const LEVELS: any = { Nursery: ['Baby', 'Middle', 'Top'], Primary: ['P1', 'P2', 'P3', 'P4', 'P5', 'P6', 'P7'], Secondary: ['S1', 'S2', 'S3', 'S4', 'S5', 'S6'], University: ['Year 1', 'Year 2', 'Year 3', 'Year 4', 'Year 5'] };
const one = (db: any, sql: string, ...a: any[]) => db.prepare(sql).bind(...a).first();
const run = (db: any, sql: string, ...a: any[]) => db.prepare(sql).bind(...a).run();

async function limit(db: any, who: string) {
  const r = await one(db, 'SELECT COUNT(*) n FROM fails WHERE who=? AND at>?', who, Date.now() - 9e5);
  if (r.n >= 10) throw new Fail('Too many wrong attempts. Wait 15 minutes and try again.', 429);
}
const failed = (db: any, who: string) => run(db, 'INSERT INTO fails VALUES (?,?)', who, Date.now());
async function record(db: any, school: string, k: string) {
  const r = await one(db, 'SELECT v FROM items WHERE school=? AND k=?', school, k);
  return r?.v ? JSON.parse(r.v) : null;
}
async function session(db: any, username: string) {
  const token = random(32);
  await run(db, 'DELETE FROM sessions WHERE expires<?', Date.now());
  await run(db, 'INSERT INTO sessions VALUES (?,?,?)', await sha(token), username, Date.now() + 12 * 3600e3);
  return token;
}
async function current(db: any, req: Request) {
  const token = (req.headers.get('authorization') || '').replace('Bearer ', '');
  const row = token && await one(db, 'SELECT u.* FROM sessions s JOIN users u ON u.username=s.username WHERE s.token=? AND s.expires>?', await sha(token), Date.now());
  if (!row) throw new Fail('Please sign in again.', 401);
  const user = JSON.parse(row.data);
  if (user.role !== 'admin') {
    const rec = await record(db, row.school, `${COL[user.role]}/${user.rec}`);
    if (!rec || rec.code !== user.code) throw new Fail('Your account was removed. Ask your Administrator.', 401);
  }
  return { user, school: row.school, username: row.username };
}
const publicUser = (u: any) => { const { code, ...rest } = u; return rest; };
const needPaid = (u: any) => { if (u.role === 'admin' && u.fee?.status !== 'paid') throw new Fail('Activate this Administrator account first.', 402); };

async function register(db: any, v: any) {
  const username = low(v.username), pw = String(v.password || '');
  if (!username || pw.length < 6) throw new Fail('Enter a username and a password of at least 6 characters.');
  if (!LEVELS[v.level] || !['admin', 'teacher', 'student', 'office'].includes(v.role)) throw new Fail('Choose a role and education level.');
  if (await one(db, 'SELECT 1 FROM users WHERE username=?', username)) throw new Fail('That username is taken.');
  const user: any = { username, role: v.role, level: v.level, email: String(v.email || '').trim(), phone: String(v.phone || '').trim() };
  let school: string;
  if (v.role === 'admin') {
    user.school = String(v.school || '').trim(); user.name = String(v.name || '').trim(); user.district = String(v.district || '').trim();
    if (!user.school || !user.name) throw new Fail('Enter your name and school name.');
    user.fee = { status: 'due' };
    const found = await one(db, 'SELECT id FROM schools WHERE name=?', low(user.school));
    if (found) {
      await limit(db, 'boss:' + found.id);
      const { results } = await db.prepare('SELECT * FROM users WHERE school=?').bind(found.id).all();
      let ok = false;
      for (const a of results) if (JSON.parse(a.data).role === 'admin' && a.hash === await pwHash(String(v.boss || ''), a.salt)) ok = true;
      if (!ok) { await failed(db, 'boss:' + found.id); throw new Fail('This school already exists. A current Administrator must enter their password to approve you.'); }
      school = found.id;
    } else {
      school = random(8);
      await run(db, 'INSERT INTO schools VALUES (?,?)', school, low(user.school));
      const sch = { id: 'SCH-0001', name: user.school, lvl: v.level, email: user.email, admin: user.phone, district: user.district };
      await run(db, 'INSERT INTO items (school,k,v,rev) VALUES (?,?,?,1)', school, 'schools/SCH-0001', JSON.stringify(sch));
    }
  } else {
    const id = up(v.rec), code = up(v.code), col = COL[v.role];
    await limit(db, 'code:' + id);
    const row = code && await one(db, "SELECT school, v FROM items WHERE k=? AND json_extract(v,'$.code')=?", `${col}/${id}`, code);
    if (!row) { await failed(db, 'code:' + id); throw new Fail('You are not in the system, or the ID or code is wrong. Ask your Administrator.'); }
    school = row.school;
    const rec = JSON.parse(row.v);
    if (rec.grade ? !LEVELS[v.level].includes(rec.grade) : rec.lvl && rec.lvl !== v.level) throw new Fail('The education level does not match your class.');
    const { results } = await db.prepare('SELECT username, data FROM users WHERE school=?').bind(school).all();
    for (const u of results) {
      const d = JSON.parse(u.data);
      if (d.role === v.role && d.rec === id) {
        if (d.code === code) throw new Fail('This person already has an account.');
        await run(db, 'DELETE FROM users WHERE username=?', u.username);
      }
    }
    const sch = rec.school ? await record(db, school, `schools/${rec.school}`) : null;
    const first = await record(db, school, 'schools/SCH-0001');
    Object.assign(user, { name: rec.name, rec: id, code, school: (sch || first)?.name || '', district: (sch || first)?.district || '' });
  }
  const salt = random(16);
  await run(db, 'INSERT INTO users VALUES (?,?,?,?,?)', username, school, JSON.stringify(user), salt, await pwHash(pw, salt));
  return { token: await session(db, username), user: publicUser(user) };
}

// What one person is allowed to see.
async function view(db: any, school: string, user: any, since = -1) {
  // Administrators see everything, so they only need the records written after their last copy.
  const { results } = await db.prepare('SELECT k, v, rev FROM items WHERE school=? AND seq>?').bind(school, user.role === 'admin' ? since : -1).all();
  const all = results.map((r: any) => ({ k: r.k, rev: r.rev, o: r.v === null ? null : JSON.parse(r.v), v: r.v }));
  if (user.role === 'admin') return all.map(({ k, v, rev }: any) => ({ k, v, rev }));
  const live = all.filter((x: any) => x.v !== null);
  const map = new Map<string, any>(live.map((x: any) => [x.k, x.o]));
  const me = map.get(`${COL[user.role]}/${user.rec}`) || {};
  const ids = new Set<string>();
  if (user.role === 'student') ids.add(user.rec);
  if (user.role === 'teacher') for (const [k, s] of map) if (k.startsWith('students/') && s.grade === me.grade && (!me.school || s.school === me.school)) ids.add(s.id);
  const parents = new Set([...ids].map(i => map.get('students/' + i)?.parent));
  const see = ({ k, o }: any) => {
    const [c, id] = [k.slice(0, k.indexOf('/')), k.slice(k.indexOf('/') + 1)];
    if (['schools', 'events', 'cfg', 'seq'].includes(c)) return true;
    if (k === `${COL[user.role]}/${user.rec}`) return true;
    if (user.role === 'office') return c === 'visitors' || k === 'ctr/vis';
    if (c === 'students') return ids.has(id);
    if (c === 'parents') return parents.has(id);
    if (c === 'reg') return ids.has(id.split('|')[0]);
    if (c === 'att') return ids.has(id);
    if (user.role === 'teacher') return c === 'teachers' || (c === 'marks' && ids.has(o.student)) || (c === 'cards' && ids.has(id.split('|')[0])) || (c === 'hist' && ids.has(o.id));
    if (c === 'marks') return ids.has(o.student) && !!map.get(`cards/${o.student}|${o.year}|${o.term}`)?.published;
    if (c === 'cards') return ids.has(id.split('|')[0]) && !!o.published;
    if (c === 'fees' || c === 'other') return ids.has(o.student);
    return false;
  };
  return live.filter(see).map(({ k, o, rev }: any) => { const { code, ...safe } = o && typeof o === 'object' && !Array.isArray(o) ? o : {} as any; return { k, rev, v: o && typeof o === 'object' && !Array.isArray(o) ? JSON.stringify(safe) : JSON.stringify(o) }; });
}

// What one person is allowed to change.
async function check(db: any, school: string, user: any, changes: any[]) {
  if (user.role === 'admin') return;
  const no = () => { throw new Fail('You do not have permission to make that change.', 403); };
  if (user.role === 'office') {
    for (const c of changes) if (!((c.k.startsWith('visitors/') && c.v !== null) || c.k === 'ctr/vis')) no();
    return;
  }
  if (user.role !== 'teacher') no();
  const me = await record(db, school, `teachers/${user.rec}`);
  const mine = async (id: string) => { const s = await record(db, school, 'students/' + id); return !!s && s.grade === me.grade && (!me.school || s.school === me.school); };
  const published = async (key: string) => !!(await record(db, school, 'cards/' + key))?.published;
  for (const c of changes) {
    const col = c.k.slice(0, c.k.indexOf('/')), id = c.k.slice(c.k.indexOf('/') + 1);
    const old = await record(db, school, c.k), now = c.v === null ? null : JSON.parse(c.v);
    if (c.k === 'seq/marks') { if (!(Number(now) >= Number(old || 0))) no(); }
    else if (col === 'marks') {
      for (const m of [old, now]) if (m && (!(await mine(m.student)) || await published(`${m.student}|${m.year}|${m.term}`))) no();
    } else if (col === 'reg') {
      const [sid, day] = id.split('|');
      if (!now || day !== today() || !(await mine(sid))) no();
    } else if (col === 'hist') {
      if (old || !now || !(await mine(now.id))) no();
    } else if (col === 'cards') {
      if (!now || old?.published || !(await mine(id.split('|')[0]))) no();
      for (const f of ['published', 'head', 'next']) if ((now[f] || '') !== (old?.[f] || '')) no();
    } else no();
  }
}

async function save(db: any, school: string, user: any, changes: any[]) {
  if (!Array.isArray(changes) || changes.length > 400) throw new Fail('Too many changes at once.');
  for (const c of changes) if (typeof c.k !== 'string' || !(c.v === null || typeof c.v === 'string') || !Number.isInteger(c.b)) throw new Fail('Bad request.');
  await check(db, school, user, changes);
  const json = JSON.stringify(changes);
  try {
    await db.batch([
      // fails the whole batch if another device changed one of these records first
      db.prepare("INSERT INTO guard SELECT 1 FROM json_each(?2) c LEFT JOIN items i ON i.school=?1 AND i.k=json_extract(c.value,'$.k') WHERE COALESCE(i.rev,0)!=json_extract(c.value,'$.b')").bind(school, json),
      db.prepare("INSERT INTO items (school,k,v,rev,seq) SELECT ?1, json_extract(value,'$.k'), json_extract(value,'$.v'), json_extract(value,'$.b')+1, (SELECT COALESCE(MAX(seq),0)+1 FROM items) FROM json_each(?2) WHERE true ON CONFLICT(school,k) DO UPDATE SET v=excluded.v, rev=excluded.rev, seq=excluded.seq").bind(school, json),
    ]);
  } catch (e: any) {
    if (String(e.message).includes('CHECK')) throw new Fail('Someone else changed these records. The latest copy has been loaded, so please enter your change again.', 409);
    throw e;
  }
}

async function api(path: string, req: Request, db: any) {
  const v: any = await req.json().catch(() => ({}));
  if (path === 'register') return register(db, v);
  if (path === 'login') {
    const username = low(v.username);
    await limit(db, username);
    const row = await one(db, 'SELECT * FROM users WHERE username=?', username);
    if (!row || row.hash !== await pwHash(String(v.password || ''), row.salt)) { await failed(db, username); throw new Fail('Wrong username or password.'); }
    return { token: await session(db, username), user: publicUser(JSON.parse(row.data)) };
  }
  if (path === 'reset') {
    const username = low(v.username);
    await limit(db, username);
    if (String(v.password || '').length < 6) throw new Fail('Use at least 6 characters.');
    const row = await one(db, 'SELECT * FROM users WHERE username=?', username);
    let ok = false;
    if (row) {
      const u = JSON.parse(row.data);
      if (u.role === 'admin') {
        const { results } = await db.prepare('SELECT * FROM users WHERE school=? AND username!=?').bind(row.school, username).all();
        for (const a of results) if (JSON.parse(a.data).role === 'admin' && a.hash === await pwHash(String(v.boss || ''), a.salt)) ok = true;
      } else {
        const rec = await record(db, row.school, `${COL[u.role]}/${u.rec}`);
        ok = !!up(v.code) && u.rec === up(v.rec) && rec?.code === up(v.code);
      }
    }
    if (!ok) { await failed(db, username); throw new Fail('Those details do not match. Check them, or ask your Administrator.'); }
    const salt = random(16);
    await run(db, 'UPDATE users SET salt=?, hash=? WHERE username=?', salt, await pwHash(v.password, salt), username);
    await run(db, 'DELETE FROM sessions WHERE username=?', username);
    return {};
  }
  const me = await current(db, req);
  if (path === 'logout') { await run(db, 'DELETE FROM sessions WHERE username=?', me.username); return {}; }
  if (path === 'activate') {
    await limit(db, 'act:' + me.username);
    const msg = [me.username, low(me.user.school), up(v.ref)].join('|');
    let ok = false;
    try {
      const key = await crypto.subtle.importKey('jwk', OWNER_KEY, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, Uint8Array.from(atob(String(v.act).replace(/\s/g, '')), c => c.charCodeAt(0)), enc.encode(msg));
    } catch {}
    if (!ok) { await failed(db, 'act:' + me.username); throw new Fail('That code does not match this username, school and transaction ID.'); }
    me.user.fee = { status: 'paid', ref: String(v.ref).trim(), date: today() };
    await run(db, 'UPDATE users SET data=? WHERE username=?', JSON.stringify(me.user), me.username);
    return { user: publicUser(me.user) };
  }
  needPaid(me.user);
  if (path === 'data') {
    // read the version first, so a change saved meanwhile is picked up next time
    const { n: version } = await one(db, 'SELECT COALESCE(MAX(seq),0) n FROM items WHERE school=?', me.school);
    const user = publicUser(me.user), since = Number.isInteger(v.since) ? v.since : -1;
    if (since === version) return { user, unchanged: true };
    const full = since < 0 || me.user.role !== 'admin';
    return { user, version, full, items: await view(db, me.school, me.user, since) };
  }
  if (path === 'save') { await save(db, me.school, me.user, v.changes); return {}; }
  throw new Fail('Not found.', 404);
}

export default {
  async fetch(request: Request, env: any): Promise<Response> {
    const { pathname } = new URL(request.url);
    const at = pathname.indexOf('/api/');
    if (at < 0) return env.ASSETS.fetch(request);
    const headers = { 'cache-control': 'no-store' };
    try {
      if (request.method !== 'POST') throw new Fail('Not found.', 404);
      return Response.json(await api(pathname.slice(at + 5), request, env.DB), { headers });
    } catch (e: any) {
      if (!(e instanceof Fail)) console.error(e);
      return Response.json({ error: e instanceof Fail ? e.message : 'The server had a problem. Please try again.' }, { status: e.status || 500, headers });
    }
  },
};
