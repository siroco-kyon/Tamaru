"use strict";
let csrf = "",
  me = null,
  resetId = null;
const $ = (id) => document.getElementById(id);
let recursiveFolder = false;
let view = "browse",
  page = 1,
  totalPages = 1,
  folder = "",
  requestId = 0,
  lastSignature = "",
  lastReportSignature = "",
  hadScan = false,
  busy = false,
  refreshing = false,
  trail = [],
  settingsTimezone = "Asia/Tokyo",
  summaryRoots = [];
const nf = new Intl.NumberFormat("ja-JP");
const fmt = (n) => nf.format(n ?? 0);
const pathName = (path) => path.split(/[\\/]/).filter(Boolean).pop() || path;
const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
function bytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  const i = Math.min(5, Math.floor(Math.log(n) / Math.log(1024)));
  return `${nf.format(Number((n / 1024 ** i).toFixed(i ? 1 : 0)))} ${u[i]}`;
}
function date(n) {
  return n == null
    ? "—"
    : new Date(n * 1000).toLocaleString("ja-JP", {
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      });
}
function modifiedDate(n) {
  return date(n == null ? null : n / 1e9);
}
function unmodified(row) {
  if (row.unmodified_days == null) return "—";
  const historical = row.status !== "確認済み" && row.uncertain !== 0;
  return `${fmt(row.unmodified_days)}日${historical ? '<div class="entry-detail">最終確認時点</div>' : ""}`;
}
function validUpdateRange() {
  const from = $("modified-from").value;
  const to = $("modified-to").value;
  if (from && to && from > to) {
    error(Error("更新日の開始日は終了日以前にしてください。"));
    return false;
  }
  return true;
}
function error(e) {
  $("error").textContent = e.message || String(e);
  $("error").classList.remove("hidden");
}
function toast(s) {
  $("toast").textContent = s;
  $("toast").classList.remove("hidden");
  setTimeout(() => $("toast").classList.add("hidden"), 3500);
}
async function api(path, body, method) {
  const r = await fetch(path, {
    method: method || (body === undefined ? "GET" : "POST"),
    headers: {
      ...(body === undefined
        ? {}
        : { "Content-Type": "application/json", "X-CSRF-Token": csrf }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const data = await r.json();
  if (r.status === 401) {
    location.replace("/login");
    throw Error("ログインしてください。");
  }
  if (!r.ok) throw Error(data.error || data.detail || "処理できませんでした");
  return data;
}

function params() {
  return new URLSearchParams({
    mode: view,
    page: String(page),
    limit: "100",
    q: $("search").value,
    root: $("root").value,
    age: view === "missing" ? "0" : $("age").value,
    unmodified_days: $("unmodified-days").value,
    modified_from: $("modified-from").value,
    modified_to: $("modified-to").value,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    sort: $("sort").value,
    folder,
    recursive: recursiveFolder ? "1" : "0",
  });
}
function candidateParams() {
  return new URLSearchParams({
    page: String(page),
    limit: "100",
    q: $("search").value,
    root: $("root").value,
    sort: $("sort").value,
  });
}
function identity(r) {
  if (r.identity === "ready")
    return '<span class="state ready">確認済み</span>';
  if (r.identity === "observing")
    return `<span class="state unknown">確認中 あと${fmt(r.identity_days_left)}日</span>`;
  return '<span class="state unknown">未観測</span>';
}
function navigate(rootId = "", path = "") {
  $("root").value = String(rootId);
  folder = path;
  recursiveFolder = true;
  view = "browse";
  page = 1;
  updateTabs();
  list().catch(error);
}
function updateTabs() {
  $("files-tab").classList.toggle("active", view === "files");
  $("folders-tab").classList.toggle("active", view === "browse");
  $("missing-tab").classList.toggle("active", view === "missing");
  $("candidates-tab").classList.toggle("active", view === "candidates");
  $("quarantine-tab").classList.toggle("active", view === "quarantine");
  const candidates = view === "candidates" || view === "quarantine";
  $("age").disabled = view === "missing" || candidates;
  ["unmodified-days", "modified-from", "modified-to", "modified-reset"].forEach(
    (id) => ($(id).disabled = candidates),
  );
  $("candidates-note").classList.toggle("hidden", !candidates);
  ["search", "root", "sort", "export"].forEach(
    (id) => ($(id).disabled = view === "quarantine"),
  );
  $("sort").querySelector('[value="age"]').textContent =
    view === "missing"
      ? "初回検出が古い順"
      : candidates
        ? "ルール超過が長い順"
        : "滞留日数が長い順";
  $("missing-note").classList.toggle("hidden", view !== "missing");
  $("missing-comparisons").classList.toggle("hidden", view !== "missing");
}
function breadcrumbs(rootId) {
  const nav = $("breadcrumb");
  nav.replaceChildren();
  const add = (label, action, current = false) => {
    if (nav.childElementCount) {
      const separator = document.createElement("span");
      separator.textContent = "/";
      separator.setAttribute("aria-hidden", "true");
      nav.appendChild(separator);
    }
    const button = document.createElement("button");
    button.textContent = label;
    button.onclick = action;
    if (current) button.setAttribute("aria-current", "page");
    nav.appendChild(button);
  };
  add(
    "すべての対象フォルダ",
    () => navigate(),
    view === "browse" && !trail.length,
  );
  trail.forEach((part, index) =>
    add(
      part.name,
      () => navigate(rootId, part.path),
      view === "browse" && index === trail.length - 1,
    ),
  );
  if (view === "files") add("ファイル一覧", () => {}, true);
  if (view === "missing") add("今回見つからない", () => {}, true);
  if (view === "candidates") add("削除候補", () => {}, true);
  if (view === "quarantine") add("退避中", () => {}, true);
}
const quarantineStates = {
  held: "退避中",
  moving: "移動中（要確認）",
  review: "要確認",
  purging: "削除中（要確認）",
};
async function listQuarantine(id) {
  const d = await api("/api/retention/quarantine");
  if (id !== requestId) return false;
  totalPages = 1;
  page = 1;
  $("result-count").textContent = `${fmt(d.rows.length)}件`;
  $("page-label").textContent = "1 / 1";
  $("prev").disabled = true;
  $("next").disabled = true;
  $("thead").innerHTML =
    '<tr><th>元の場所</th><th class="num">容量</th><th>退避日時</th><th>完全削除の予定</th><th>状態</th></tr>';
  $("tbody").innerHTML = d.rows
    .map(
      (r) =>
        `<tr><td><div class="filename">${esc(pathName(r.original_path))}</div><div class="path">${esc(r.original_path)}</div><div class="entry-detail">退避先: ${esc(r.path)}</div></td><td class="num">${bytes(r.size)}</td><td style="white-space:nowrap">${date(r.moved)}</td><td style="white-space:nowrap">${r.status === "held" && d.purges ? date(r.purge_after) + " 以降" : r.status === "held" ? "削除しない（退避のみ）" : "—"}</td><td><span class="state ${r.status === "held" ? "" : "unknown"}">${esc(quarantineStates[r.status] || r.status)}</span>${r.error ? '<div class="entry-detail">' + esc(r.error) + "</div>" : ""}</td></tr>`,
    )
    .join("");
  $("empty").classList.toggle("hidden", d.rows.length !== 0);
  $("empty").querySelector("strong").textContent = "退避中のファイルはありません";
  $("empty").querySelector("span").textContent =
    "「自動削除」で退避したファイルがここに表示されます。";
  $("location-title").textContent = "退避中のファイル";
  $("location-path").textContent = "自動削除で退避したファイル";
  $("location-summary").textContent = `${fmt(d.rows.length)}ファイル · 合計 ${bytes(d.rows.reduce((n, r) => n + r.size, 0))}`;
  $("candidates-note").textContent =
    `退避先には「退避日\\対象フォルダ名\\元の相対パス」の形で、元のフォルダ構成のまま保存しています。元に戻す場合は、退避日のフォルダの中身を元の場所へ移動してください。「自動削除」では退避から${d.quarantine_days}日以上経ったファイルを次回の収集の後に完全削除し、「退避のみ」では削除しません。「要確認」は自動で再処理しません。`;
  $("subtree-files").classList.add("hidden");
  breadcrumbs("");
  $("error").classList.add("hidden");
  return true;
}
async function list() {
  const id = ++requestId;
  if (view === "quarantine") return listQuarantine(id);
  if (!validUpdateRange()) return false;
  let d;
  try {
    d = await api(
      view === "candidates"
        ? "/api/retention/candidates?" + candidateParams()
        : (view === "browse" ? "/api/browse?" : "/api/list?") + params(),
    );
  } catch (e) {
    lastSignature = "";
    throw e;
  }
  if (id !== requestId) return false;
  totalPages = Math.max(1, Math.ceil(d.count / d.limit));
  if (page > totalPages) {
    page = totalPages;
    return list();
  }
  $("result-count").textContent =
    `${fmt(d.count)}件${d.count ? "中 " + fmt((page - 1) * d.limit + 1) + "–" + fmt(Math.min(page * d.limit, d.count)) + "件を表示" : ""}`;
  $("page-label").textContent = `${page} / ${fmt(totalPages)}`;
  $("prev").disabled = page <= 1;
  $("next").disabled = page >= totalPages;
  $("thead").innerHTML =
    view === "candidates"
      ? '<tr><th>ファイル名 / フォルダ</th><th class="num">容量</th><th>ファイル更新日時</th><th class="num">未更新日数</th><th class="num">滞留日数</th><th class="num">ルール超過</th><th>同一性の確認</th></tr>'
      : view === "missing"
      ? '<tr><th>ファイル名 / 元のフォルダ</th><th class="num">前回確認時の容量</th><th>ファイル更新日時</th><th class="num">未更新日数</th><th>最後に確認した収集</th><th>見つからなかった収集</th><th>状態</th></tr>'
      : view === "files"
        ? '<tr><th>ファイル名 / フォルダ</th><th class="num">容量</th><th>ファイル更新日時</th><th class="num">未更新日数</th><th class="num">滞留日数</th><th>初回検出</th><th>最終確認 / 状態</th></tr>'
        : '<tr><th>名前</th><th class="num">容量</th><th>ファイル更新日時</th><th class="num">未更新日数</th><th class="num">ファイル数</th><th class="num">最長滞留日数</th><th>最終確認 / 状態</th></tr>';
  $("tbody").innerHTML = d.rows
    .map((r, i) =>
      view === "candidates"
        ? `<tr><td><div class="filename">${esc(r.name)}</div><div class="path" title="${esc(r.path)}">${esc(r.parent)}</div></td><td class="num" title="${fmt(r.size)} bytes">${bytes(r.size)}</td><td style="white-space:nowrap">${modifiedDate(r.mtime_ns)}</td><td class="num">${unmodified(r)}</td><td class="num"><span class="age old">${fmt(r.age)}日</span></td><td class="num">${fmt(r.over_days)}日</td><td>${identity(r)}</td></tr>`
        : view === "missing"
        ? `<tr><td><div class="filename">${esc(r.name)}</div><div class="path" title="${esc(r.path)}">${esc(r.parent)}</div></td><td class="num" title="${fmt(r.size)} bytes">${bytes(r.size)}</td><td style="white-space:nowrap">${modifiedDate(r.mtime_ns)}</td><td class="num">${unmodified(r)}</td><td style="white-space:nowrap">${date(r.last_seen)}</td><td style="white-space:nowrap">${date(r.missing_at)}</td><td><span class="state unknown">今回見つからず</span></td></tr>`
        : view === "files"
          ? `<tr><td><div class="filename">${esc(r.name)}</div><div class="path" title="${esc(r.path)}">${esc(r.parent)}</div></td><td class="num" title="${fmt(r.size)} bytes">${bytes(r.size)}</td><td style="white-space:nowrap">${modifiedDate(r.mtime_ns)}</td><td class="num">${unmodified(r)}</td><td class="num"><span class="age ${r.age >= 30 ? "old" : ""}">${fmt(r.age)}日</span></td><td style="white-space:nowrap">${date(r.first_seen)}</td><td><div style="white-space:nowrap">${date(r.last_seen)}</div><span class="state ${r.status === "未確認" ? "unknown" : ""}">${esc(r.status)}</span></td></tr>`
          : `<tr><td><div class="entry-name"><span class="entry-icon" aria-hidden="true">${r.kind === "folder" ? "📁" : "📄"}</span><div>${r.kind === "folder" ? `<button class="folder-button" data-row="${i}" title="${esc(r.path)}">${esc(r.name)}</button><div class="entry-detail">配下を含む${!d.root_id ? " · " + esc(r.path) : ""}</div>` : `<div class="filename" title="${esc(r.path)}">${esc(r.name)}</div><div class="entry-detail">このフォルダ直下のファイル</div>`}</div></div></td><td class="num">${bytes(r.bytes)}</td><td style="white-space:nowrap">${r.kind === "folder" ? "—" : modifiedDate(r.mtime_ns)}</td><td class="num">${unmodified(r)}</td><td class="num">${r.kind === "folder" ? fmt(r.count) + "件" : "—"}</td><td class="num"><span class="age ${r.age >= 30 ? "old" : ""}">${fmt(r.age)}日</span></td><td>${date(r.last_seen)}<br><span class="state ${r.uncertain ? "unknown" : ""}">${r.uncertain ? "未確認 " + fmt(r.uncertain) + "件" : "確認済み"}</span></td></tr>`,
    )
    .join("");
  $("tbody")
    .querySelectorAll("[data-row]")
    .forEach(
      (b) =>
        (b.onclick = () => {
          const r = d.rows[Number(b.dataset.row)];
          navigate(r.root_id, r.path);
        }),
    );
  $("empty").classList.toggle("hidden", d.count !== 0);
  if (!d.count) {
    $("empty").querySelector("strong").textContent = hadScan
      ? "該当するファイルがありません"
      : "まだ記録がありません";
    $("empty").querySelector("span").textContent = hadScan
      ? "検索条件を変えるか、収集結果を確認してください。"
      : "対象フォルダを設定し、「今すぐ収集」を押してください。";
    if (view === "candidates") {
      $("empty").querySelector("strong").textContent =
        d.rule.mode === "off"
          ? "削除ルールが無効です"
          : "ルールに当てはまるファイルはありません";
      $("empty").querySelector("span").textContent =
        d.rule.mode === "off"
          ? "「削除ルール」で日数と基準を設定すると、候補を確認できます。"
          : "検索条件と対象フォルダを確認してください。";
    }
    if (view === "missing") {
      $("empty").querySelector("strong").textContent =
        "表示できるファイルはありません";
      $("empty").querySelector("span").textContent =
        "検索条件と対象フォルダの収集状態を確認してください。初回の収集では比較できません。";
    }
  }
  if (view === "browse") {
    trail = d.breadcrumbs;
    folder = d.folder;
    recursiveFolder = true;
    $("location-title").textContent = trail.length
      ? trail[trail.length - 1].name
      : "対象フォルダ";
    $("location-path").textContent =
      folder || "登録した対象フォルダごとの配下合計";
    $("location-summary").textContent =
      `配下 ${fmt(d.totals.count)}ファイル · ${bytes(d.totals.bytes)}${d.totals.uncertain ? " · 未確認 " + fmt(d.totals.uncertain) + "件" : ""}（現在の検索・日数条件）`;
  } else {
    $("location-title").textContent =
      view === "missing"
        ? "今回見つからないファイル"
        : view === "candidates"
          ? "削除候補（" + d.label + "）"
          : "ファイル一覧";
    $("location-path").textContent =
      folder ||
      ($("root").value
        ? $("root").selectedOptions[0].textContent
        : "すべての対象フォルダ");
    $("location-summary").textContent =
      `${fmt(d.count)}ファイル · 配下の階層をまとめて表示`;
    if (view === "candidates") {
      $("location-summary").textContent =
        `${fmt(d.count)}ファイル · 合計 ${bytes(d.bytes)}`;
      $("candidates-note").textContent =
        (d.rule.mode === "auto" || d.rule.mode === "quarantine"
          ? "最新の収集で確認できたファイルのうち、削除ルールに当てはまるものです。同一性の確認が済んだファイルは、収集の後に元のフォルダ構成のまま退避先へ移動します（1回100ファイル・10GiBまで）。" +
            (d.rule.mode === "auto" ? "退避から7日後に完全削除します。" : "完全削除はしません。")
          : "最新の収集で確認できたファイルのうち、削除ルールに当てはまるものです。「アラートのみ」のため削除しません。") +
        "「同一性の確認」は、ファイルID・作成日時・更新日時・容量がルールと同じ日数だけ変わっていないかを示します。削除はこの確認が済んだファイルだけが対象です。";
    }
    if (view === "missing") {
      $("location-summary").textContent =
        `${fmt(d.count)}ファイル · 確認・消失の日時は収集の開始時刻です。ファイル更新日時は最後に取得した値です。前回の収集にエラーがあった場合は、最後に確認できた時点からの変化です。`;
      $("missing-comparisons").textContent =
        (d.comparisons || [])
          .map(
            (r) =>
              `${r.path}：${date(r.observed_at)} · ${r.status === "完了" ? "判定済み" : "判定できません（" + r.status + "）。エラーを確認して再収集してください"}`,
          )
          .join(" / ") || "対象フォルダを設定し、収集を実行してください。";
    }
  }
  $("subtree-files").classList.toggle(
    "hidden",
    view !== "browse" || !d.root_id,
  );
  breadcrumbs(view === "browse" ? d.root_id : $("root").value);
  $("error").classList.add("hidden");
  return true;
}
async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    const d = await api("/api/summary");
    hadScan = d.runs.length > 0;
    busy = d.progress.running;
    $("total-count").textContent = fmt(d.totals.count);
    const size = bytes(d.totals.bytes).split(" ");
    $("total-size").innerHTML =
      `${esc(size[0])} <small>${esc(size[1])}</small>`;
    $("aged-count").textContent = fmt(d.totals.aged);
    $("aged-size").textContent = "合計 " + bytes(d.totals.aged_bytes);
    $("max-age").textContent = fmt(d.totals.max_age);
    $("uncertain").textContent =
      "未確認のファイル " + fmt(d.totals.uncertain) + "件";
    $("scan-status").textContent =
      d.progress.message +
      (busy ? " · " + fmt(d.progress.files) + "件検出" : "");
    $("status-dot").classList.toggle("busy", busy);
    $("scan").disabled = busy;
    $("settings").disabled = busy;
    $("scan").textContent = busy ? "収集中…" : "今すぐ収集";
    $("scan-path").textContent = d.progress.current;
    $("scan-path").classList.toggle("hidden", !busy);
    $("data-location").textContent =
      "Tamaru " +
      d.version +
      (d.retention && d.retention.rule.mode === "auto"
        ? " · 自動削除が有効"
        : d.retention && d.retention.rule.mode === "quarantine"
          ? " · 退避のみが有効"
          : " · 調査専用");
    summaryRoots = d.roots;
    renderRetentionAlert(d.retention);
    const s = d.progress.schedule;
    const j = d.progress.last_job;
    $("schedule-status").textContent =
      "自動収集: " +
      (s.enabled ? "毎日 " + s.time + "（" + s.timezone + "）" : "無効") +
      " / 最新の実行: " +
      (j ? date(j.started) + " · " + j.status + " · " + j.actor : "未実行");
    $("freshness").textContent = busy ? "前回の結果を表示しています" : "";
    const old = $("root").value;
    const trendRoot = document.getElementById("trend-root");
    if (
      trendRoot.value &&
      !d.roots.some((r) => String(r.id) === trendRoot.value)
    ) {
      trendRoot.value = "";
    }
    const rootHTML =
      '<option value="">すべての対象フォルダ</option>' +
      d.roots
        .map((r) => {
          const name = pathName(r.path);
          const duplicate = d.roots.some(
            (other) => other.id !== r.id && pathName(other.path) === name,
          );
          return `<option value="${r.id}" title="${esc(r.path)}">${esc(duplicate ? r.path : name)}</option>`;
        })
        .join("");
    if ($("root").innerHTML !== rootHTML) {
      $("root").innerHTML = rootHTML;
      $("root").value = old;
      if (!$("root").value) {
        $("root").value = "";
        folder = "";
        trail = [];
      }
    }
    $("runs").innerHTML =
      d.runs
        .map(
          (r) =>
            `<tr><td style="white-space:nowrap">${date(r.started)}</td><td class="path">${esc(r.path)}</td><td class="num">${fmt(r.files)}件</td><td><span class="run-status">${esc(r.status)}</span></td><td class="num">${fmt(r.errors)} / ${fmt(r.skipped)}</td></tr>`,
        )
        .join("") ||
      '<tr><td colspan="5" class="muted">まだ収集していません。</td></tr>';
    $("errors-detail").classList.toggle("hidden", d.errors.length === 0);
    $("errors-label").textContent = "最新の収集のエラー（最大100件を表示）";
    $("errors-list").innerHTML = d.errors
      .map(
        (e) =>
          `<div class="error-item"><strong>${esc(e.path)}</strong><br>${esc(e.message)}</div>`,
      )
      .join("");
    const reportSignature = JSON.stringify([
      d.totals,
      d.retention && d.retention.evaluated_at,
      d.roots.map((r) => [r.id, r.latest_run, r.status]),
      busy,
    ]);
    const signature = reportSignature + Math.floor(d.now / 60);
    if (signature !== lastSignature) {
      if (await list()) lastSignature = signature;
    }
    if (reportSignature !== lastReportSignature) {
      if (await refreshReports()) lastReportSignature = reportSignature;
    }
  } catch (e) {
    error(e);
  } finally {
    refreshing = false;
  }
}
function renderRetentionAlert(a) {
  const show = !!a && (a.count > 0 || !!(a.auto && (a.auto.error || a.auto.moved || a.auto.purged)));
  $("retention-alert").classList.toggle("hidden", !show);
  if (!show) return;
  $("retention-alert-title").textContent =
    `削除ルール（${a.label}）に当てはまるファイルが ${fmt(a.count)}件（${bytes(a.bytes)}）あります`;
  const auto = a.rule.mode === "auto" || a.rule.mode === "quarantine";
  const label = a.rule.mode === "auto" ? "自動削除" : "退避";
  const r = a.auto;
  $("retention-alert-detail").textContent =
    `前回の確認から新しく当てはまったファイル: ${fmt(a.new_count)}件 · 確認日時: ${date(a.evaluated_at)}` +
    (a.observation_error
      ? " · 同一性を確認できませんでした: " + a.observation_error
      : "") +
    (!auto
      ? " · アラートのみのため削除しません。"
      : r
        ? ` · ${label}（${date(r.at)}）: 退避 ${fmt(r.moved)}件` +
          (a.rule.mode === "auto" ? ` / 完全削除 ${fmt(r.purged)}件` : "") +
          ` / スキップ ${fmt(r.skipped + r.purge_skipped)}件` +
          (r.remaining ? ` / 上限のため次回以降 ${fmt(r.remaining)}件` : "") +
          (r.error ? " · " + r.error : "")
        : ` · ${label}は次回の収集の後に行います。`);
}
function setView(mode) {
  view = mode;
  page = 1;
  folder = "";
  trail = [];
  $("root").value = "";
  recursiveFolder = true;
  updateTabs();
  list().catch(error);
}
$("files-tab").onclick = () => setView("files");
$("folders-tab").onclick = () => setView("browse");
$("missing-tab").onclick = () => setView("missing");
$("candidates-tab").onclick = () => setView("candidates");
$("quarantine-tab").onclick = () => setView("quarantine");
$("retention-alert-open").onclick = () => setView("candidates");
$("subtree-files").onclick = () => {
  view = "files";
  page = 1;
  recursiveFolder = true;
  updateTabs();
  list().catch(error);
};
let searchTimer;
$("search").oninput = () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    page = 1;
    list().catch(error);
  }, 250);
};
[
  "root",
  "age",
  "sort",
  "unmodified-days",
  "modified-from",
  "modified-to",
].forEach(
  (id) =>
    ($(id).onchange = () => {
      if (id === "root") {
        folder = "";
        trail = [];
        recursiveFolder = true;
      }
      page = 1;
      list().catch(error);
    }),
);
$("modified-reset").onclick = () => {
  $("unmodified-days").value = "0";
  $("modified-from").value = "";
  $("modified-to").value = "";
  page = 1;
  list().catch(error);
};
$("prev").onclick = () => {
  page--;
  list().catch(error);
};
$("next").onclick = () => {
  page++;
  list().catch(error);
};
$("settings").onclick = async () => {
  try {
    const c = await api("/api/config");
    $("targets").value = c.targets.join("\n");
    $("daily-enabled").checked = c.enabled;
    $("daily-time").value = c.time;
    settingsTimezone = c.timezone;
    $("schedule-timezone").textContent = c.timezone;
    $("modal-error").textContent = "";
    $("modal").classList.remove("hidden");
    $("targets").focus();
  } catch (e) {
    error(e);
  }
};
$("cancel").onclick = () => {
  $("modal").classList.add("hidden");
  $("settings").focus();
};
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("modal").classList.contains("hidden"))
    $("cancel").click();
  if (e.key === "Escape" && !$("retention-modal").classList.contains("hidden"))
    $("retention-cancel").click();
});
$("save").onclick = async () => {
  try {
    await api("/api/config", {
      targets: $("targets").value.split(/\r?\n/),
      enabled: $("daily-enabled").checked,
      time: $("daily-time").value,
      timezone: settingsTimezone,
    });
    $("modal").classList.add("hidden");
    folder = "";
    trail = [];
    $("root").value = "";
    page = 1;
    lastSignature = "";
    await refresh();
    toast("対象フォルダを保存しました。収集で記録を開始できます。");
  } catch (e) {
    $("modal-error").textContent = e.message;
  }
};
$("scan").onclick = async () => {
  try {
    $("error").classList.add("hidden");
    $("scan").disabled = true;
    await api("/api/scan", {});
    await refresh();
  } catch (e) {
    error(e);
    $("scan").disabled = false;
  }
};
$("export").onclick = () => {
  if (!validUpdateRange()) return;
  const candidates = view === "candidates";
  const a = document.createElement("a");
  a.href = candidates
    ? "/api/retention/export?" + candidateParams()
    : "/api/export?" + params();
  a.download = candidates
    ? "Tamaru-retention-candidates.csv"
    : "Tamaru-files.csv";
  document.body.appendChild(a);
  a.click();
  a.remove();
  toast("現在の絞り込み条件で、全件のファイル一覧をCSV出力します。");
};

$("retention-settings").onclick = async () => {
  try {
    const d = await api("/api/retention");
    const rule = d.rule;
    $("retention-mode").value = rule.mode;
    document
      .querySelectorAll('[name="retention-basis"]')
      .forEach((r) => (r.checked = r.value === rule.basis));
    $("retention-days").value = rule.days;
    $("retention-days").min = d.min_days;
    $("retention-days").max = d.max_days;
    $("retention-patterns").value = rule.exclude_patterns.join("\n");
    $("retention-quarantine").value = rule.quarantine;
    $("retention-quarantine-field").classList.toggle(
      "hidden",
      rule.mode !== "auto" && rule.mode !== "quarantine",
    );
    const excluded = new Set(rule.excluded_roots);
    $("retention-roots").innerHTML =
      summaryRoots
        .map(
          (r, i) =>
            `<label><input type="checkbox" data-root="${i}" ${excluded.has(r.key) ? "" : "checked"} /> ${esc(r.path)}</label>`,
        )
        .join("") || '<span class="muted">対象フォルダがありません。</span>';
    $("retention-error").textContent = "";
    $("retention-modal").classList.remove("hidden");
    $("retention-mode").focus();
  } catch (e) {
    error(e);
  }
};
$("retention-mode").onchange = () =>
  $("retention-quarantine-field").classList.toggle(
    "hidden",
    !["auto", "quarantine"].includes($("retention-mode").value),
  );
$("retention-cancel").onclick = () => {
  $("retention-modal").classList.add("hidden");
  $("retention-settings").focus();
};
$("retention-save").onclick = async () => {
  try {
    const basis = document.querySelector('[name="retention-basis"]:checked');
    const mode = $("retention-mode").value;
    if (
      (mode === "auto" &&
        !confirm(
          "自動削除を有効にします。収集の後に、条件を満たしたファイルを退避先へ移動し、7日後に完全削除します。よろしいですか？",
        )) ||
      (mode === "quarantine" &&
        !confirm(
          "退避のみを有効にします。収集の後に、条件を満たしたファイルを元のフォルダ構成のまま退避先へ移動します（完全削除はしません）。よろしいですか？",
        ))
    )
      return;
    const d = await api("/api/retention", {
      mode: $("retention-mode").value,
      basis: basis ? basis.value : "first_seen",
      days: Number($("retention-days").value),
      excluded_roots: [
        ...$("retention-roots").querySelectorAll("[data-root]"),
      ]
        .filter((c) => !c.checked)
        .map((c) => summaryRoots[Number(c.dataset.root)].path),
      exclude_patterns: $("retention-patterns").value.split(/\r?\n/),
      quarantine: $("retention-quarantine").value,
    });
    $("retention-modal").classList.add("hidden");
    renderRetentionAlert(d.alert);
    lastSignature = "";
    await refresh();
    toast(
      d.rule.mode === "off"
        ? "削除ルールを無効にしました。"
        : d.rule.mode === "auto" || d.rule.mode === "quarantine"
          ? (d.rule.mode === "auto" ? "自動削除" : "退避のみ") +
            "を有効にしました。同一性の確認が済んだファイルから、収集の後に退避します。"
          : "削除ルールを保存しました。次回の収集から同一性の確認を行います。",
    );
  } catch (e) {
    $("retention-error").textContent = e.message;
  }
};
$("logout").onclick = async () => {
  try {
    await api("/api/logout", {});
    location.replace("/login");
  } catch (e) {
    error(e);
  }
};
async function showAdmins() {
  const rows = await api("/api/admins");
  $("admins-list").innerHTML = rows
    .map(
      (a) =>
        `<div class="admin-row"><div><strong>${esc(a.display_name)}</strong><br><span class="muted">${esc(a.username)} · ${a.enabled ? "有効" : "無効"}${me && a.id === me.id ? " · ログイン中" : ""}</span></div><div><button data-reset="${a.id}">パスワード再設定</button> <button data-toggle="${a.id}" data-enabled="${a.enabled ? 0 : 1}">${a.enabled ? "無効化" : "有効化"}</button></div></div>`,
    )
    .join("");
  $("admins-list")
    .querySelectorAll("[data-reset]")
    .forEach(
      (b) =>
        (b.onclick = () => {
          resetId = Number(b.dataset.reset);
          $("password-target").textContent = rows.find(
            (a) => a.id === resetId,
          ).username;
          $("reset-password").value = "";
          $("password-error").textContent = "";
          $("password-modal").classList.remove("hidden");
        }),
    );
  $("admins-list")
    .querySelectorAll("[data-toggle]")
    .forEach(
      (b) =>
        (b.onclick = async () => {
          if (
            !confirm(
              "この管理者を" +
                (b.dataset.enabled === "1" ? "有効" : "無効") +
                "にしますか？",
            )
          )
            return;
          try {
            await api(
              "/api/admins/" + b.dataset.toggle,
              { enabled: b.dataset.enabled === "1" },
              "PATCH",
            );
            await showAdmins();
          } catch (e) {
            $("admin-error").textContent = e.message;
          }
        }),
    );
}
$("admin-settings").onclick = async () => {
  try {
    await showAdmins();
    $("admin-error").textContent = "";
    $("admins-modal").classList.remove("hidden");
  } catch (e) {
    error(e);
  }
};
$("close-admins").onclick = () => {
  $("admins-modal").classList.add("hidden");
  $("new-password").value = "";
};
$("add-admin").onclick = async () => {
  try {
    await api("/api/admins", {
      username: $("new-username").value,
      display_name: $("new-display").value,
      password: $("new-password").value,
    });
    $("new-password").value = "";
    $("new-username").value = "";
    $("new-display").value = "";
    $("admin-error").textContent = "";
    await showAdmins();
    toast("管理者を追加しました。");
  } catch (e) {
    $("admin-error").textContent = e.message;
  }
};
$("cancel-password").onclick = () => {
  $("password-modal").classList.add("hidden");
  $("reset-password").value = "";
};
$("save-password").onclick = async () => {
  try {
    await api(
      "/api/admins/" + resetId,
      { password: $("reset-password").value },
      "PATCH",
    );
    $("reset-password").value = "";
    $("password-modal").classList.add("hidden");
    toast("パスワードを再設定しました。対象者のログインは解除されます。");
    if (resetId === me.id) location.replace("/login");
  } catch (e) {
    $("password-error").textContent = e.message;
  }
};
const actions = {
  login: "ログイン",
  logout: "ログアウト",
  login_failed: "ログイン失敗",
  admin_created: "管理者追加",
  admin_changed: "管理者変更",
  config_changed: "収集設定変更",
  scan_requested: "収集実行",
  scan_finished: "収集終了",
  scan_failed: "収集失敗",
  csv_export: "CSV出力",
  folderage_import: "FolderAgeから取り込み",
  retention_rule_changed: "削除ルール変更",
  retention_evaluated: "削除ルールの確認",
  retention_failed: "削除ルールの確認失敗",
  retention_auto_skipped: "自動削除の見送り",
  retention_auto_failed: "自動削除の中止",
  retention_plan_prepared: "削除候補の確定",
  retention_move_started: "退避開始",
  retention_moved: "退避",
  retention_move_skipped: "退避スキップ",
  retention_purge_started: "完全削除開始",
  retention_purged: "完全削除",
  retention_purge_skipped: "完全削除スキップ",
};
$("audit-button").onclick = async () => {
  try {
    const rows = await api("/api/audit");
    $("audit-list").innerHTML = rows
      .map(
        (r) =>
          `<div class="error-item"><strong>${esc(actions[r.action] || r.action)}</strong> · ${esc(r.actor)} · ${date(r.at)}<br><span class="muted">${esc(r.detail)}</span></div>`,
      )
      .join("");
    $("audit-modal").classList.remove("hidden");
  } catch (e) {
    error(e);
  }
};
$("close-audit").onclick = () => $("audit-modal").classList.add("hidden");
async function init() {
  try {
    me = await api("/api/me");
    csrf = me.csrf;
    $("current-user").textContent = me.display_name;
    await refresh();
  } catch (e) {
    error(e);
  }
}
init();
const poll = setInterval(refresh, 5000);
