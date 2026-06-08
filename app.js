"use strict";

// Small teaching parameters keep every operation inspectable in the browser.
// Production elections require audited libraries, large groups and distributed key custody.
const GROUP = { p: 467n, q: 233n, g: 4n };
const VOTER_COUNT = 10;

const state = {
  secretKey: 0n,
  publicKey: 0n,
  electionId: "",
  voters: [],
  ballots: [],
  selectedVote: 1,
  closed: false,
  logs: []
};

const ui = {};

document.addEventListener("DOMContentLoaded", async () => {
  cacheUi();
  bindEvents();
  await initializeElection();
});

function cacheUi() {
  [
    "resetButton", "startButton", "explainButton", "workflow", "voterSelect",
    "identityFingerprint", "noncePreview", "castButton", "demoButton",
    "verifiedCount", "electionStatus", "auditBody", "ballotSummary",
    "tallyButton", "resultSection", "resultTitle", "approveResult",
    "rejectResult", "turnoutResult", "aggregateCipher", "eventLog",
    "toggleLogButton", "toast"
  ].forEach((id) => { ui[id] = document.getElementById(id); });
  ui.choiceButtons = [...document.querySelectorAll(".choice")];
}

function bindEvents() {
  ui.startButton.addEventListener("click", () => ui.workflow.scrollIntoView({ behavior: "smooth" }));
  ui.explainButton.addEventListener("click", () => document.getElementById("explanation").scrollIntoView({ behavior: "smooth" }));
  ui.resetButton.addEventListener("click", initializeElection);
  ui.voterSelect.addEventListener("change", updateIdentityPreview);
  ui.choiceButtons.forEach((button) => {
    button.addEventListener("click", () => {
      state.selectedVote = Number(button.dataset.vote);
      ui.choiceButtons.forEach((item) => item.classList.toggle("active", item === button));
    });
  });
  ui.castButton.addEventListener("click", castSelectedBallot);
  ui.demoButton.addEventListener("click", simulateRemainingBallots);
  ui.tallyButton.addEventListener("click", tallyElection);
  ui.toggleLogButton.addEventListener("click", toggleLog);
}

async function initializeElection() {
  setBusy(true, "正在初始化…");
  ui.resultSection.classList.add("hidden");
  ui.noncePreview.textContent = "提交时安全生成";
  state.secretKey = randomScalar();
  state.publicKey = modPow(GROUP.g, state.secretKey, GROUP.p);
  state.electionId = crypto.randomUUID();
  state.ballots = [];
  state.closed = false;
  state.logs = [];
  state.voters = [];

  for (let index = 0; index < VOTER_COUNT; index += 1) {
    const keyPair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
    const publicKeyBytes = await crypto.subtle.exportKey("raw", keyPair.publicKey);
    state.voters.push({
      id: index + 1,
      name: `登记选民 ${String(index + 1).padStart(2, "0")}`,
      keyPair,
      fingerprint: await digestHex(new Uint8Array(publicKeyBytes)),
      voted: false
    });
  }

  addLog(`可信方生成 ElGamal 公钥 y=${state.publicKey}，选举编号 ${state.electionId.slice(0, 8)}…`);
  addLog(`已登记 ${VOTER_COUNT} 名选民并生成 ECDSA 身份密钥。`);
  renderAll();
  setBusy(false);
  showToast("新一轮安全选举已就绪");
}

async function castSelectedBallot() {
  if (state.closed) return showToast("本轮投票已经结束");
  const voter = selectedVoter();
  if (!voter || voter.voted) return showToast("请选择尚未投票的登记身份");

  setBusy(true, "正在加密与证明…");
  try {
    const ballot = await createBallot(voter, state.selectedVote);
    const verified = await verifyBallot(ballot, voter);
    if (!verified.signature || !verified.proof) throw new Error("选票验证未通过");

    ballot.verified = verified;
    voter.voted = true;
    state.ballots.push(ballot);
    addLog(`选民 ${pad(voter.id)} 的密文已接收：A=${ballot.A}, B=${ballot.B}。`);
    addLog(`选民 ${pad(voter.id)} 的数字签名与 OR 零知识证明验证通过。`);
    renderAll();
    showToast(`选民 ${pad(voter.id)} 的加密选票已记入审计板`);
  } catch (error) {
    addLog(`选票提交失败：${error.message}`);
    showToast("提交失败，请重试");
  } finally {
    setBusy(false);
  }
}

async function simulateRemainingBallots() {
  if (state.closed) return showToast("本轮投票已经结束");
  const remaining = state.voters.filter((voter) => !voter.voted);
  if (!remaining.length) return showToast("所有登记选民都已投票");

  setBusy(true, "正在模拟选票…");
  try {
    for (const voter of remaining) {
      const vote = crypto.getRandomValues(new Uint8Array(1))[0] % 2;
      const ballot = await createBallot(voter, vote);
      ballot.verified = await verifyBallot(ballot, voter);
      if (!ballot.verified.signature || !ballot.verified.proof) throw new Error(`选民 ${voter.id} 验证失败`);
      voter.voted = true;
      state.ballots.push(ballot);
      addLog(`模拟选民 ${pad(voter.id)} 完成加密投票，签名及证明验证通过。`);
    }
    renderAll();
    showToast(`已模拟提交 ${remaining.length} 张合法选票`);
  } catch (error) {
    addLog(`模拟过程终止：${error.message}`);
    showToast("模拟过程出现错误");
  } finally {
    setBusy(false);
  }
}

async function createBallot(voter, vote) {
  const r = randomScalar();
  const A = modPow(GROUP.g, r, GROUP.p);
  const encodedVote = modPow(GROUP.g, BigInt(vote), GROUP.p);
  const B = mod(encodedVote * modPow(state.publicKey, r, GROUP.p), GROUP.p);
  const proof = await createOrProof({ A, B, r, vote });
  const message = ballotMessage(voter.id, A, B);
  const signature = new Uint8Array(await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    voter.keyPair.privateKey,
    new TextEncoder().encode(message)
  ));
  ui.noncePreview.textContent = `r=${r}（已使用）`;
  return { voterId: voter.id, A, B, proof, signature, createdAt: new Date() };
}

async function verifyBallot(ballot, voter) {
  const signature = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    voter.keyPair.publicKey,
    ballot.signature,
    new TextEncoder().encode(ballotMessage(voter.id, ballot.A, ballot.B))
  );
  const proof = await verifyOrProof(ballot);
  return { signature, proof };
}

async function createOrProof({ A, B, r, vote }) {
  const real = vote;
  const fake = 1 - vote;
  const e = [0n, 0n];
  const z = [0n, 0n];
  const a = [0n, 0n];
  const b = [0n, 0n];

  e[fake] = randomScalar();
  z[fake] = randomScalar();
  const fakeBase = mod(B * modInverse(modPow(GROUP.g, BigInt(fake), GROUP.p), GROUP.p), GROUP.p);
  a[fake] = mod(modPow(GROUP.g, z[fake], GROUP.p) * modInverse(modPow(A, e[fake], GROUP.p), GROUP.p), GROUP.p);
  b[fake] = mod(modPow(state.publicKey, z[fake], GROUP.p) * modInverse(modPow(fakeBase, e[fake], GROUP.p), GROUP.p), GROUP.p);

  const w = randomScalar();
  a[real] = modPow(GROUP.g, w, GROUP.p);
  b[real] = modPow(state.publicKey, w, GROUP.p);

  const challenge = await proofChallenge(A, B, a, b);
  e[real] = mod(challenge - e[fake], GROUP.q);
  z[real] = mod(w + e[real] * r, GROUP.q);
  return { a, b, e, z };
}

async function verifyOrProof(ballot) {
  const { A, B, proof } = ballot;
  const challenge = await proofChallenge(A, B, proof.a, proof.b);
  if (mod(proof.e[0] + proof.e[1], GROUP.q) !== challenge) return false;

  for (let branch = 0; branch <= 1; branch += 1) {
    const i = BigInt(branch);
    const base = mod(B * modInverse(modPow(GROUP.g, i, GROUP.p), GROUP.p), GROUP.p);
    const leftA = modPow(GROUP.g, proof.z[branch], GROUP.p);
    const rightA = mod(proof.a[branch] * modPow(A, proof.e[branch], GROUP.p), GROUP.p);
    const leftB = modPow(state.publicKey, proof.z[branch], GROUP.p);
    const rightB = mod(proof.b[branch] * modPow(base, proof.e[branch], GROUP.p), GROUP.p);
    if (leftA !== rightA || leftB !== rightB) return false;
  }
  return true;
}

async function proofChallenge(A, B, a, b) {
  const material = [state.electionId, A, B, a[0], b[0], a[1], b[1]].join("|");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(material));
  let value = 0n;
  for (const byte of new Uint8Array(digest)) value = (value << 8n) + BigInt(byte);
  return value % GROUP.q;
}

function tallyElection() {
  if (!state.ballots.length || state.closed) return;
  state.closed = true;

  let aggregateA = 1n;
  let aggregateB = 1n;
  for (const ballot of state.ballots) {
    aggregateA = mod(aggregateA * ballot.A, GROUP.p);
    aggregateB = mod(aggregateB * ballot.B, GROUP.p);
  }

  const decryptedGroupValue = mod(
    aggregateB * modInverse(modPow(aggregateA, state.secretKey, GROUP.p), GROUP.p),
    GROUP.p
  );
  const approvals = discreteLogSmall(decryptedGroupValue, state.ballots.length);
  const rejects = state.ballots.length - approvals;

  ui.approveResult.textContent = approvals;
  ui.rejectResult.textContent = rejects;
  ui.turnoutResult.textContent = `${Math.round(state.ballots.length / VOTER_COUNT * 100)}%`;
  ui.aggregateCipher.textContent = `(${aggregateA}, ${aggregateB})`;
  ui.resultTitle.textContent = approvals > state.ballots.length / 2 ? "议案通过" : "议案未通过";
  ui.resultSection.classList.remove("hidden");
  addLog(`聚合 ${state.ballots.length} 份密文，得到 (${aggregateA}, ${aggregateB})。`);
  addLog(`只解密聚合密文：赞成 ${approvals}，反对 ${rejects}。本轮投票关闭。`);
  renderAll();
  ui.resultSection.scrollIntoView({ behavior: "smooth", block: "center" });
  showToast("同态计票完成，结果已公开");
}

function discreteLogSmall(target, max) {
  let current = 1n;
  for (let count = 0; count <= max; count += 1) {
    if (current === target) return count;
    current = mod(current * GROUP.g, GROUP.p);
  }
  throw new Error("聚合结果不在预期票数范围内");
}

function renderAll() {
  renderVoterOptions();
  renderAuditTable();
  renderMetrics();
  renderLogs();
  updateIdentityPreview();
}

function renderVoterOptions() {
  const previous = Number(ui.voterSelect.value);
  ui.voterSelect.innerHTML = state.voters.map((voter) =>
    `<option value="${voter.id}" ${voter.voted ? "disabled" : ""}>${voter.name}${voter.voted ? " · 已投票" : ""}</option>`
  ).join("");
  const available = state.voters.find((voter) => voter.id === previous && !voter.voted)
    || state.voters.find((voter) => !voter.voted);
  if (available) ui.voterSelect.value = String(available.id);
  ui.voterSelect.disabled = state.closed || !available;
}

function renderAuditTable() {
  if (!state.ballots.length) {
    ui.auditBody.innerHTML = `
      <tr class="empty-row"><td colspan="5">
        <div class="empty-state"><span>◇</span><strong>审计板还是空的</strong>
        <small>提交选票后，可公开验证的信息会出现在这里。</small></div>
      </td></tr>`;
    return;
  }
  ui.auditBody.innerHTML = state.ballots.map((ballot) => `
    <tr>
      <td><div class="audit-id"><span>${pad(ballot.voterId)}</span> VOTER-${pad(ballot.voterId)}</div></td>
      <td><code>(${ballot.A}, ${ballot.B})</code></td>
      <td><span class="check">✓ 有效</span> <code>${hex(ballot.signature).slice(0, 12)}…</code></td>
      <td><span class="check">✓ 0 / 1 合法</span></td>
      <td><span class="status-valid">已记入</span></td>
    </tr>
  `).join("");
}

function renderMetrics() {
  const count = state.ballots.length;
  ui.verifiedCount.textContent = count;
  ui.ballotSummary.textContent = count ? `${count} 份合法密文 · ${VOTER_COUNT - count} 人未投票` : "等待第一张选票";
  ui.electionStatus.textContent = state.closed ? "计票已完成" : "投票进行中";
  ui.tallyButton.disabled = !count || state.closed;
  ui.castButton.disabled = state.closed || count === VOTER_COUNT;
  ui.demoButton.disabled = state.closed || count === VOTER_COUNT;
}

function renderLogs() {
  ui.eventLog.innerHTML = state.logs.map((entry) =>
    `<p><time>${escapeHtml(entry.time)}</time>${escapeHtml(entry.message)}</p>`
  ).join("");
  ui.eventLog.scrollTop = ui.eventLog.scrollHeight;
}

function updateIdentityPreview() {
  const voter = selectedVoter();
  ui.identityFingerprint.textContent = voter ? `SHA-256 · ${voter.fingerprint.slice(0, 16)}…` : "无可用身份";
}

function selectedVoter() {
  return state.voters.find((voter) => voter.id === Number(ui.voterSelect.value));
}

function setBusy(busy, label = "") {
  const noVotersLeft = state.voters.length > 0 && state.voters.every((voter) => voter.voted);
  ui.castButton.textContent = busy && label ? label : "加密、签名并投票";
  ui.castButton.disabled = busy || state.closed || noVotersLeft;
  ui.demoButton.disabled = busy || state.closed || noVotersLeft;
  ui.resetButton.disabled = busy;
  ui.voterSelect.disabled = busy || state.closed || noVotersLeft;
}

function toggleLog() {
  const collapsed = ui.eventLog.classList.toggle("collapsed");
  ui.toggleLogButton.textContent = collapsed ? "展开日志" : "收起日志";
}

function addLog(message) {
  state.logs.push({
    time: new Date().toLocaleTimeString("zh-CN", { hour12: false }),
    message
  });
  renderLogs();
}

function showToast(message) {
  ui.toast.textContent = message;
  ui.toast.classList.add("show");
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => ui.toast.classList.remove("show"), 2400);
}

function ballotMessage(voterId, A, B) {
  return `${state.electionId}|${voterId}|${A}|${B}`;
}

function randomScalar() {
  const values = new Uint32Array(2);
  crypto.getRandomValues(values);
  const combined = (BigInt(values[0]) << 32n) | BigInt(values[1]);
  return combined % (GROUP.q - 1n) + 1n;
}

function modPow(base, exponent, modulus) {
  let result = 1n;
  let value = mod(base, modulus);
  let power = exponent;
  while (power > 0n) {
    if (power & 1n) result = mod(result * value, modulus);
    value = mod(value * value, modulus);
    power >>= 1n;
  }
  return result;
}

function modInverse(value, modulus) {
  return modPow(mod(value, modulus), modulus - 2n, modulus);
}

function mod(value, modulus) {
  return ((value % modulus) + modulus) % modulus;
}

async function digestHex(bytes) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

function hex(bytes) {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function pad(value) {
  return String(value).padStart(2, "0");
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}
