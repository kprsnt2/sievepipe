/**
 * pRAsh Agents Public Showcase — zero-dependency client script.
 * Works offline and on any static host with zero external CDNs or inline event handlers.
 */
(() => {
  'use strict';

  const THEME_KEY = 'prash-site-theme';

  function getStoredTheme() {
    try {
      return localStorage.getItem(THEME_KEY);
    } catch {
      return null;
    }
  }

  function setStoredTheme(theme) {
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {
      // Restricted WebView or offline context; ignore.
    }
  }

  function effectiveTheme() {
    const attr = document.documentElement.getAttribute('data-theme');
    if (attr === 'dark' || attr === 'light') return attr;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
      ? 'dark'
      : 'light';
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    const btn = document.getElementById('theme-toggle');
    if (btn) {
      btn.textContent = theme === 'dark' ? 'Light mode' : 'Dark mode';
      btn.setAttribute('aria-pressed', String(theme === 'dark'));
    }
  }

  function initTheme() {
    const stored = getStoredTheme();
    if (stored === 'dark' || stored === 'light') {
      applyTheme(stored);
    } else {
      const btn = document.getElementById('theme-toggle');
      if (btn) {
        btn.textContent = effectiveTheme() === 'dark' ? 'Light mode' : 'Dark mode';
      }
    }
    const btn = document.getElementById('theme-toggle');
    if (btn) {
      btn.addEventListener('click', () => {
        const next = effectiveTheme() === 'dark' ? 'light' : 'dark';
        applyTheme(next);
        setStoredTheme(next);
      });
    }
  }

  function initCopyButtons(scope = document) {
    scope.querySelectorAll('.copy-code-btn').forEach((btn) => {
      if (btn.dataset.bound === '1') return;
      btn.dataset.bound = '1';
      btn.addEventListener('click', async () => {
        const codeEl = btn.closest('.code-block')?.querySelector('pre code');
        if (!codeEl) return;
        const text = codeEl.textContent || '';
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(text);
          } else {
            const ta = document.createElement('textarea');
            ta.value = text;
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            ta.remove();
          }
          const orig = btn.textContent;
          btn.textContent = 'Copied';
          setTimeout(() => { btn.textContent = orig; }, 1200);
        } catch {
          btn.textContent = 'Copy failed';
        }
      });
    });
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#39;');
  }

  function fmtNum(n) {
    return Number(n || 0).toLocaleString('en-US');
  }

  function fmtTokens(n) {
    const v = Number(n || 0);
    if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(2)}M`;
    if (v >= 1_000) return `${(v / 1_000).toFixed(1)}K`;
    return String(v);
  }

  function fmtHours(min) {
    const hrs = Number(min || 0) / 60;
    return hrs >= 1 ? `${hrs.toFixed(1)}h` : `${Number(min || 0).toFixed(0)}m`;
  }

  function fmtUsd(v) {
    const n = Number(v || 0);
    return n > 0 ? `$${n.toFixed(2)}` : '$0.00';
  }

  // Main showcase initialization (skipped on standalone blog pages that have no #site-data)
  function initShowcase() {
    const dataEl = document.getElementById('site-data');
    if (!dataEl) return;

    const DATA = JSON.parse(dataEl.textContent || '{}');
    const agents = DATA.snapshot?.agents || [];
    const blogs = DATA.blogs || [];
    const findings = DATA.findings || [];
    const labs = DATA.labs || [];

    // 1. Tabs with hash persistence
    const tabBtns = Array.from(document.querySelectorAll('.tab-btn'));
    const tabPanels = Array.from(document.querySelectorAll('.tab-panel'));
    const validTabs = new Set(tabBtns.map((b) => b.dataset.tab));

    function activateTab(tabId, updateHash = true) {
      if (!validTabs.has(tabId)) return;
      tabBtns.forEach((b) => {
        const active = b.dataset.tab === tabId;
        b.setAttribute('aria-selected', String(active));
        b.tabIndex = active ? 0 : -1;
      });
      tabPanels.forEach((p) => {
        p.classList.toggle('active', p.id === `panel-${tabId}`);
      });
      if (updateHash && history.replaceState) {
        history.replaceState(null, '', `#${tabId}`);
      }
    }

    tabBtns.forEach((btn) => {
      btn.addEventListener('click', () => activateTab(btn.dataset.tab));
    });

    const initialHash = (window.location.hash || '').replace(/^#/, '');
    if (validTabs.has(initialHash)) {
      activateTab(initialHash, false);
    }

    window.addEventListener('hashchange', () => {
      const next = (window.location.hash || '').replace(/^#/, '');
      if (validTabs.has(next)) activateTab(next, false);
    });

    // 2. Bar chart switcher
    let currentMetric = 'workDone';
    const chartEl = document.getElementById('agent-bar-chart');
    const metricButtons = Array.from(document.querySelectorAll('.seg-btn[data-metric]'));

    function renderBarChart(metric) {
      if (!chartEl) return;
      const metricCfg = {
        workDone: { fmt: (a) => `${fmtNum(a.workDone)}`, cls: '' },
        workMin: { fmt: (a) => fmtHours(a.workMin), cls: 'bar-fill-indigo' },
        agyTokens: { fmt: (a) => fmtTokens(a.agyTokens), cls: '' },
        claudeUsd: { fmt: (a) => fmtUsd(a.claudeUsd), cls: 'bar-fill-amber' },
        teamChats: { fmt: (a) => fmtNum(a.teamChats), cls: 'bar-fill-indigo' },
      }[metric];

      const sorted = [...agents].sort((a, b) => Number(b[metric] || 0) - Number(a[metric] || 0));
      const maxVal = Math.max(1, ...sorted.map((a) => Number(a[metric] || 0)));

      chartEl.innerHTML = sorted
        .map((a) => {
          const val = Number(a[metric] || 0);
          const pct = val > 0 ? Math.max(2, (val / maxVal) * 100) : 0;
          return `<div class="bar-row">
            <span class="bar-label" title="${escapeHtml(a.label)}">${escapeHtml(a.icon)} ${escapeHtml(a.label)}</span>
            <div class="bar-track"><div class="bar-fill ${metricCfg.cls}" style="width:${pct.toFixed(1)}%"></div></div>
            <span class="bar-val">${escapeHtml(metricCfg.fmt(a))}</span>
          </div>`;
        })
        .join('');
    }

    metricButtons.forEach((btn) => {
      btn.addEventListener('click', () => {
        currentMetric = btn.dataset.metric;
        metricButtons.forEach((b) => b.classList.toggle('active', b === btn));
        renderBarChart(currentMetric);
      });
    });
    renderBarChart(currentMetric);

    // 3. Sortable per-agent table
    let sortKey = 'workDone';
    let sortDir = 'desc';
    const tbody = document.getElementById('agents-tbody');
    const sortBtns = Array.from(document.querySelectorAll('.sort-btn[data-sort]'));

    function renderTable() {
      if (!tbody) return;
      const mult = sortDir === 'asc' ? 1 : -1;
      const sorted = [...agents].sort((a, b) => {
        if (sortKey === 'label') return a.label.localeCompare(b.label) * mult;
        return (Number(a[sortKey] || 0) - Number(b[sortKey] || 0)) * mult;
      });

      tbody.innerHTML = sorted
        .map((a) => {
          const totalRuns = Number(a.okRuns || 0) + Number(a.failRuns || 0);
          return `<tr>
            <td>
              <div class="agent-cell">
                <span class="agent-icon" aria-hidden="true">${escapeHtml(a.icon)}</span>
                <div>
                  <span class="agent-name">${escapeHtml(a.label)}</span>
                  <span class="agent-role">${escapeHtml(a.role)}</span>
                </div>
              </div>
            </td>
            <td class="num"><strong>${fmtNum(a.workDone)}</strong></td>
            <td class="num">${fmtNum(totalRuns)}</td>
            <td class="num ${a.failRuns ? '' : 'num-muted'}">${fmtNum(a.failRuns)}</td>
            <td class="num">${fmtHours(a.workMin)}</td>
            <td class="num">${fmtTokens(a.agyTokens)}</td>
            <td class="num ${a.claudeUsd ? '' : 'num-muted'}">${fmtUsd(a.claudeUsd)}</td>
            <td class="num ${a.teamChats ? '' : 'num-muted'}">${fmtNum(a.teamChats)}</td>
            <td class="num">${fmtNum(a.skills)}</td>
          </tr>`;
        })
        .join('');

      sortBtns.forEach((btn) => {
        const isActive = btn.dataset.sort === sortKey;
        btn.classList.toggle('active', isActive);
        const arrow = btn.querySelector('.sort-arrow');
        if (arrow) {
          arrow.textContent = isActive ? (sortDir === 'asc' ? '▲' : '▼') : '↕';
        }
      });
    }

    sortBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.sort;
        if (sortKey === key) {
          sortDir = sortDir === 'desc' ? 'asc' : 'desc';
        } else {
          sortKey = key;
          sortDir = key === 'label' ? 'asc' : 'desc';
        }
        renderTable();
      });
    });
    renderTable();

    // 4. Research Findings search & filter
    const findingsList = document.getElementById('findings-grid');
    const findingSearch = document.getElementById('finding-search');
    const findingConf = document.getElementById('finding-confidence');
    const findingCount = document.getElementById('finding-count');
    const findingCatBtns = Array.from(document.querySelectorAll('.pill-btn[data-finding-cat]'));
    let findingCat = 'all';

    function renderFindings() {
      if (!findingsList) return;
      const q = (findingSearch?.value || '').trim().toLowerCase();
      const conf = findingConf?.value || 'all';
      const filtered = findings.filter((f) => {
        if (findingCat !== 'all' && f.category !== findingCat) return false;
        if (conf !== 'all' && f.confidence !== conf) return false;
        if (q) {
          const hay = `${f.id} ${f.title} ${f.category} ${f.evidence} ${f.caveats}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      if (findingCount) {
        findingCount.textContent = `${filtered.length} of ${findings.length}`;
      }

      if (filtered.length === 0) {
        findingsList.innerHTML = `<div class="empty-state">No findings match that filter. Clear the search or pick another category.</div>`;
        return;
      }

      findingsList.innerHTML = filtered
        .map((f) => {
          const confCls = f.confidence === 'high' ? 'badge-accent' : f.confidence === 'medium-high' ? 'badge-indigo' : 'badge-amber';
          return `<article class="card finding-card">
            <div class="finding-top">
              <span class="finding-id">${escapeHtml(f.id)}</span>
              <span class="badge badge-muted">${escapeHtml(f.category)}</span>
              <span class="badge ${confCls}">${escapeHtml(f.confidence)}</span>
            </div>
            <h3 class="finding-title">${escapeHtml(f.title)}</h3>
            <details class="finding-details">
              <summary>Evidence &amp; caveats</summary>
              <div class="finding-details-body">
                ${f.evidence ? `<p><strong>Evidence:</strong> ${escapeHtml(f.evidence)}</p>` : ''}
                ${f.confidenceDetail ? `<p><strong>Confidence:</strong> ${escapeHtml(f.confidenceDetail)}</p>` : ''}
                ${f.caveats ? `<p><strong>Caveats:</strong> ${escapeHtml(f.caveats)}</p>` : ''}
              </div>
            </details>
          </article>`;
        })
        .join('');
    }

    findingCatBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        findingCat = btn.dataset.findingCat;
        findingCatBtns.forEach((b) => b.classList.toggle('active', b === btn));
        renderFindings();
      });
    });
    findingSearch?.addEventListener('input', renderFindings);
    findingConf?.addEventListener('change', renderFindings);
    renderFindings();

    // 5. Random Labs search & filter
    const labsList = document.getElementById('labs-grid');
    const labSearch = document.getElementById('lab-search');
    const labCount = document.getElementById('lab-count');
    const labCatBtns = Array.from(document.querySelectorAll('.pill-btn[data-lab-cat]'));
    let labCat = 'all';

    function renderLabs() {
      if (!labsList) return;
      const q = (labSearch?.value || '').trim().toLowerCase();
      const filtered = labs.filter((l) => {
        if (labCat !== 'all' && l.category !== labCat) return false;
        if (q) {
          const hay = `${l.title} ${l.slug} ${l.category} ${l.hook} ${l.surprise} ${l.verifiedResult}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      if (labCount) {
        labCount.textContent = `${filtered.length} of ${labs.length}`;
      }

      if (filtered.length === 0) {
        labsList.innerHTML = `<div class="empty-state">No labs match that search.</div>`;
        return;
      }

      labsList.innerHTML = filtered
        .map((l) => `<article class="card lab-card">
          <div class="finding-top">
            <span class="badge badge-indigo">${escapeHtml(l.category)}</span>
            <span class="blog-meta">${escapeHtml(l.date)}</span>
          </div>
          <h3>${escapeHtml(l.title)}</h3>
          <p class="lab-hook">${escapeHtml(l.hook)}</p>
          ${l.verifiedResult ? `<div class="lab-result">${escapeHtml(l.verifiedResult)}</div>` : ''}
          <div class="blog-actions">
            <button type="button" class="btn" data-open-lab="${escapeHtml(l.slug)}">Read Lab README</button>
          </div>
        </article>`)
        .join('');

      labsList.querySelectorAll('[data-open-lab]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const lab = labs.find((x) => x.slug === btn.dataset.openLab);
          if (lab) openModal(`${lab.date} · ${lab.slug}`, lab.readmeHtml, null);
        });
      });
    }

    labCatBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        labCat = btn.dataset.labCat;
        labCatBtns.forEach((b) => b.classList.toggle('active', b === btn));
        renderLabs();
      });
    });
    labSearch?.addEventListener('input', renderLabs);
    renderLabs();

    // 5b. Scout Radar search filter
    const radarSearch = document.getElementById('radar-search');
    const radarCount = document.getElementById('radar-count');
    const radarCards = Array.from(document.querySelectorAll('[data-radar-card]'));
    radarSearch?.addEventListener('input', () => {
      const q = (radarSearch.value || '').trim().toLowerCase();
      let shown = 0;
      radarCards.forEach((card) => {
        const match = !q || (card.textContent || '').toLowerCase().includes(q);
        card.hidden = !match;
        if (match) {
          shown++;
          if (q) card.open = true;
        }
      });
      if (radarCount) radarCount.textContent = `${shown} of ${radarCards.length}`;
    });

    // 6. Modal reader (Blogs & Lab READMEs)
    const modal = document.getElementById('reader-modal');
    const modalTitle = document.getElementById('modal-title');
    const modalBody = document.getElementById('modal-body');
    const modalStandalone = document.getElementById('modal-standalone');
    const modalClose = document.getElementById('modal-close');

    function openModal(label, html, standaloneHref) {
      if (!modal || !modalBody) return;
      modalTitle.textContent = label;
      modalBody.innerHTML = html;
      if (modalStandalone) {
        if (standaloneHref) {
          modalStandalone.href = standaloneHref;
          modalStandalone.hidden = false;
        } else {
          modalStandalone.hidden = true;
        }
      }
      initCopyButtons(modalBody);
      modal.hidden = false;
      document.body.style.overflow = 'hidden';
      modalClose?.focus();
    }

    function closeModal() {
      if (!modal) return;
      modal.hidden = true;
      document.body.style.overflow = '';
    }

    modalClose?.addEventListener('click', closeModal);
    modal?.addEventListener('click', (e) => {
      if (e.target === modal) closeModal();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && modal && !modal.hidden) closeModal();
    });

    document.querySelectorAll('[data-open-blog]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const post = blogs.find((b) => b.slug === btn.dataset.openBlog);
        if (post) {
          openModal(`${post.date} · ${post.readingMinutes} min read`, post.html, `blogs/${post.slug}.html`);
        }
      });
    });
  }

  initTheme();
  initCopyButtons(document);
  initShowcase();
})();
