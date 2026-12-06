// 対戦の勝ち星ルール変更（未実施＝負け）のテスト
// - 両方実施した日: スコア比較（従来どおり）
// - 過去日で片方だけ実施: 実施した方の勝ち（両方に問題が出ていた日のみ）
// - 片方にしか問題が出ていない日・両方未実施の日: 数えない
// - 当日分は両方解き終わるまで確定しない
const { spawn } = require('child_process');
const fs = require('fs');
const BASE = 'http://127.0.0.1:18203';
const DIR = '/tmp/quiz-forfeit';
let pass = 0, fail = 0;
function ok(cond, name) { if (cond) { pass++; console.log('PASS', name); } else { fail++; console.log('FAIL', name); } }
async function j(method, p, body, headers) {
  const r = await fetch(BASE + p, { method, headers: Object.assign({ 'Content-Type': 'application/json' }, headers || {}), body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}
function jstDate(offsetDays) {
  const d = new Date(Date.now() + 9 * 3600 * 1000 + offsetDays * 86400 * 1000);
  return d.toISOString().slice(0, 10);
}
// correct: 正解数（全問回答）。null なら未実施（回答なし）
function makeDay(date, correct) {
  const questions = [1, 2, 3, 4, 5].map((n) => ({ id: date + '-m' + n, subject: n % 2 ? '理科' : '社会', unit: '中1単元', q: '問題' + n, choices: ['a', 'b', 'c', 'd'], answer: 0, explanation: '解説', memoryTip: 'コツ' }));
  const answers = {};
  if (correct != null) questions.forEach((q, i) => { answers[q.id] = i < correct ? 0 : 1; });
  return { questions, extraPool: [], answers, extraSets: [] };
}
function startServer() {
  const srv = spawn('node', ['server.js'], { cwd: __dirname + '/..', env: Object.assign({}, process.env, { PORT: '18203', DATA_DIR: DIR }), stdio: 'pipe' });
  srv.stderr.on('data', (d) => process.stdout.write('[srv] ' + d));
  return srv;
}
(async () => {
  fs.rmSync(DIR, { recursive: true, force: true }); fs.mkdirSync(DIR, { recursive: true });
  let srv = startServer();
  await new Promise((r) => setTimeout(r, 1200));
  try {
    const setup = await j('POST', '/api/auth/setup', { password: 'adminpass' });
    ok(setup.body.ok, 'admin setup');
    const AH = { Authorization: 'Bearer ' + setup.body.token };
    ok((await j('POST', '/api/admin/settings', { player2Pass: 'nahopass' }, AH)).body.ok, 'set naho pass');
    ok((await j('POST', '/api/admin/settings', { player3Pass: 'daikipass' }, AH)).body.ok, 'set daiki pass');
  } finally { srv.kill(); }
  await new Promise((r) => setTimeout(r, 300));

  // データファイルに過去日の結果を直接注入する
  const file = DIR + '/quiz-data.json';
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  const D = data.profiles.daughter.days, K = data.profiles.daiki.days;
  const today = jstDate(0);
  // A: 両方実施（なほ3点・だいき5点）→ だいき勝ち
  D[jstDate(-1)] = makeDay(jstDate(-1), 3); K[jstDate(-1)] = makeDay(jstDate(-1), 5);
  // B: 過去日・だいきだけ実施 → だいき勝ち（不戦勝）
  D[jstDate(-2)] = makeDay(jstDate(-2), null); K[jstDate(-2)] = makeDay(jstDate(-2), 5);
  // C: なほにしか問題が出ていない日（だいき参加前）→ 数えない
  D[jstDate(-3)] = makeDay(jstDate(-3), 5);
  // D: 両方未実施 → 数えない
  D[jstDate(-4)] = makeDay(jstDate(-4), null); K[jstDate(-4)] = makeDay(jstDate(-4), null);
  // E: 過去日・なほだけ実施 → なほ勝ち（不戦勝）
  D[jstDate(-5)] = makeDay(jstDate(-5), 2); K[jstDate(-5)] = makeDay(jstDate(-5), null);
  // F: 両方実施・同点 → 引き分け
  D[jstDate(-6)] = makeDay(jstDate(-6), 4); K[jstDate(-6)] = makeDay(jstDate(-6), 4);
  // G: 当日・だいきだけ実施 → まだ確定しない（数えない）
  D[today] = makeDay(today, null); K[today] = makeDay(today, 5);
  fs.writeFileSync(file, JSON.stringify(data, null, 1));

  srv = startServer();
  await new Promise((r) => setTimeout(r, 1200));
  try {
    const kLogin = await j('POST', '/api/player/login', { pass: 'daikipass' });
    ok(kLogin.body.ok && kLogin.body.who === 'daiki', 'daiki login');
    const KH = { Authorization: 'Bearer ' + kLogin.body.token };
    const kToday = await j('GET', '/api/player/today', null, KH);
    const W = kToday.body.rival.wins;
    ok(W.me === 2 && W.rv === 1 && W.draws === 1, 'daiki view: daiki 2 wins, naho 1 win, 1 draw (got ' + JSON.stringify(W) + ')');

    const nLogin = await j('POST', '/api/player/login', { pass: 'nahopass' });
    const NH = { Authorization: 'Bearer ' + nLogin.body.token };
    const nToday = await j('GET', '/api/player/today', null, NH);
    const W2 = nToday.body.rival.wins;
    ok(W2.me === 1 && W2.rv === 2 && W2.draws === 1, 'naho view mirrored: naho 1 win, daiki 2 wins, 1 draw (got ' + JSON.stringify(W2) + ')');
  } finally {
    srv.kill();
    console.log('RESULT', pass, 'passed', fail, 'failed');
    process.exit(fail ? 1 : 0);
  }
})();
