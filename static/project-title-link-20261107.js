/* ABiT: scheduled chat titles open their agent; other project chat titles open their project.
   Shared by the live frontend and source builds without replacing unrelated UI bundles. */
(() => {
  'use strict';
  if (window.__abitProjectTitleLink20261107) return;
  window.__abitProjectTitleLink20261107 = true;

  const chatPath = /^\/c\/([0-9a-f-]{36})\/?$/i;
  const folderIdPattern = /^[a-z0-9_-]{1,128}$/i;
  const titleSelector = '#chat-container nav .min-w-0.truncate.py-1.text-left';
  let activeChatId = null;
  let folderId = null;
  let automationId = null;
  let requestVersion = 0;
  let markedElement = null;
  let refreshScheduled = false;

  const getChatId = () => {
    const match = location.pathname.match(chatPath);
    return match ? match[1] : null;
  };
  const getTitle = () => document.querySelector(titleSelector);
  const destination = () => {
    if (automationId) return '/automations/' + encodeURIComponent(automationId);
    return folderId ? '/folders/' + encodeURIComponent(folderId) : null;
  };

  const removeMark = () => {
    if (!markedElement) return;
    markedElement.classList.remove('abit-project-title-link');
    markedElement.removeAttribute('role');
    markedElement.removeAttribute('tabindex');
    markedElement.removeAttribute('aria-label');
    markedElement.removeAttribute('title');
    markedElement = null;
  };

  const mark = () => {
    const el = getTitle();
    if (!destination() || !el || markedElement === el) return;
    removeMark();
    markedElement = el;
    el.classList.add('abit-project-title-link');
    el.setAttribute('role', 'link');
    el.setAttribute('tabindex', '0');
    el.setAttribute('aria-label', 'Open ' + (automationId ? 'agent' : 'project') + ' for ' + (el.textContent || 'this chat').trim());
    el.setAttribute('title', automationId ? 'Open agent' : 'Open containing project');
  };

  const loadDestination = async (chatId, version) => {
    let token = null;
    try { token = localStorage.getItem('token'); } catch (_) {}
    if (!token) return;
    try {
      const res = await fetch('/api/v1/chats/' + encodeURIComponent(chatId), {
        headers: { Accept: 'application/json', authorization: 'Bearer ' + token },
        credentials: 'same-origin',
        cache: 'no-store'
      });
      if (!res.ok) return;
      const json = await res.json();
      if (version !== requestVersion || getChatId() !== chatId) return;
      const linkedAgentId = json.chat?.meta?.automation_id;
      if (typeof linkedAgentId === 'string' && folderIdPattern.test(linkedAgentId)) {
        automationId = linkedAgentId;
      }
      if (typeof json.folder_id === 'string' && folderIdPattern.test(json.folder_id)) {
        folderId = json.folder_id;
      }
      mark();
    } catch (_) {
      // The header remains ordinary text if chat metadata cannot be fetched.
    }
  };

  const refresh = () => {
    refreshScheduled = false;
    const chatId = getChatId();
    if (chatId !== activeChatId) {
      removeMark();
      activeChatId = chatId;
      folderId = null;
      automationId = null;
      requestVersion += 1;
      if (chatId) void loadDestination(chatId, requestVersion);
    }
    if (chatId) {
      if (markedElement && !markedElement.isConnected) markedElement = null;
      mark();
    }
  };

  const queueRefresh = () => {
    if (refreshScheduled) return;
    refreshScheduled = true;
    requestAnimationFrame(refresh);
  };

  const openDestination = (event) => {
    if (getChatId() !== activeChatId) return;
    const target = getTitle();
    const href = destination();
    if (!target || !href || !event.target || !target.contains(event.target)) return;
    if (event.type === 'click' && event.button !== 0) return;
    if (event.type === 'keydown' && event.key !== 'Enter' && event.key !== ' ') return;
    if (event.type === 'keydown' && document.activeElement !== target) return;
    event.preventDefault();
    if (event.metaKey || event.ctrlKey) window.open(href, '_blank', 'noopener');
    else window.location.assign(href);
  };

  document.addEventListener('click', openDestination, true);
  document.addEventListener('keydown', openDestination, true);
  window.addEventListener('popstate', queueRefresh);
  window.addEventListener('hashchange', queueRefresh);

  const start = () => {
    if (!document.getElementById('abit-project-title-link-style')) {
      const style = document.createElement('style');
      style.id = 'abit-project-title-link-style';
      style.textContent = '#chat-container nav .abit-project-title-link{cursor:pointer}' +
        '#chat-container nav .abit-project-title-link:hover{text-decoration:underline}' +
        '#chat-container nav .abit-project-title-link:focus-visible{outline:2px solid #3b82f6;outline-offset:3px;border-radius:4px}';
      document.head.appendChild(style);
    }
    const observer = new MutationObserver(queueRefresh);
    observer.observe(document.body, { childList: true, subtree: true });
    queueRefresh();
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true });
  else start();
})();
