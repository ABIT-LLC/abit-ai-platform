/* ABiT AI sandbox Controls integration.
 * A scoped compatibility layer for the deployed Svelte sandbox.
 * Reuses its existing conversation authorization, polling, and input handlers.
 */
(() => {
  'use strict';
  if (window.__abitSandboxControls20261107) return;
  window.__abitSandboxControls20261107 = true;
  const VERSION = '20261107-controls';
  const records = new Map();
  const openerSelector = 'button[data-testid="open-chatgpt-conversation"]';
  const widthKey = 'abit.relaySandbox.dockWidth';
  let launchTrigger = null;
  let sequence = 0;
  let storedWidth = 0;
  try { storedWidth = Number(sessionStorage.getItem(widthKey)) || 0; } catch {}
  const style = document.createElement('style');
  style.id = 'abit-sandbox-controls-20261107';
  style.textContent = `
[data-testid="relay-sandbox"][data-layout-version="20261107-controls"]{position:fixed!important;inset:0 0 0 auto!important;z-index:10000!important;display:flex!important;align-items:stretch!important;justify-content:flex-end!important;width:var(--abit-sandbox-width,76vw)!important;height:100dvh!important;min-height:0!important;max-height:none!important;max-width:100vw!important;overflow:visible!important;padding:0!important;box-sizing:border-box!important;background:transparent!important;isolation:isolate;pointer-events:none!important}
[data-layout-version="20261107-controls"]>[role="dialog"]{position:relative!important;display:flex!important;flex-direction:column!important;flex:1 1 0!important;width:100%!important;height:100%!important;min-width:0!important;min-height:0!important;max-height:none!important;max-width:100%!important;margin:0!important;border:0!important;border-left:1px solid #d1d5db!important;border-radius:0!important;background:#fff!important;color:#111827!important;overflow:hidden!important;box-shadow:-16px 0 48px #0005!important;pointer-events:auto!important}
.dark [data-layout-version="20261107-controls"]>[role="dialog"]{background:#171717!important;color:#f3f4f6!important;border-color:#404040!important}
[data-layout-version="20261107-controls"]>[role="dialog"]>header{display:flex!important;align-items:center!important;justify-content:space-between!important;flex-wrap:wrap!important;gap:8px 12px!important;flex:0 0 auto!important;padding:12px 16px!important;border-bottom:1px solid #80808044!important}
[data-layout-version="20261107-controls"] header>div:first-child{flex:1 1 180px!important;min-width:0!important}
[data-layout-version="20261107-controls"] header>div:last-child{display:flex!important;flex-wrap:wrap!important;gap:6px!important;flex:0 1 auto!important;align-items:center!important}
[data-layout-version="20261107-controls"] header button,[data-layout-version="20261107-controls"] [data-testid="toggle-relay-sandbox-input"]{display:inline-flex!important;align-items:center!important;justify-content:center!important;min-height:36px!important;min-width:36px!important;padding:6px 10px!important;border:1px solid #80808066!important;border-radius:8px!important;font:inherit!important;font-size:13px!important;line-height:20px!important;color:inherit!important;background:transparent!important;white-space:nowrap;cursor:pointer}
[data-layout-version="20261107-controls"] button:focus-visible,[data-layout-version="20261107-controls"] [role="separator"]:focus-visible,[data-testid="open-relay-sandbox-toolbar"]:focus-visible,[data-testid="open-relay-sandbox-controls"]:focus-visible{outline:2px solid #60a5fa!important;outline-offset:2px!important}
[data-layout-version="20261107-controls"] header button:hover,[data-layout-version="20261107-controls"] [data-testid="toggle-relay-sandbox-input"]:hover{background:#80808020!important}
[data-layout-version="20261107-controls"] button:disabled{opacity:.45!important;cursor:default!important}
[data-layout-version="20261107-controls"] header h2{margin:0!important;font-size:15px!important;line-height:21px!important;color:inherit!important}
[data-layout-version="20261107-controls"] header p{margin:2px 0 0!important;font-size:12px!important;line-height:18px!important;color:#6b7280!important}
.dark [data-layout-version="20261107-controls"] header p{color:#a3a3a3!important}
[data-layout-version="20261107-controls"] [data-sandbox-body]{display:flex!important;flex-direction:column!important;flex:1 1 0!important;min-height:0!important;min-width:0!important;padding:10px!important;gap:8px!important;overflow:hidden!important;background:transparent!important}
[data-layout-version="20261107-controls"] [data-sandbox-body]>:not([data-sandbox-screen]){flex:0 0 auto!important}
[data-layout-version="20261107-controls"] [data-sandbox-status]{display:flex!important;flex-wrap:wrap!important;align-items:center!important;gap:6px!important}
[data-layout-version="20261107-controls"] [data-sandbox-status]>span{flex:1 1 auto!important}
[data-layout-version="20261107-controls"] [data-sandbox-screen]{display:flex!important;align-items:center!important;justify-content:center!important;flex:1 1 0!important;min-height:80px!important;min-width:0!important;width:100%!important;overflow:hidden!important;background:#090b10!important;border:1px solid #80808055!important;border-radius:10px!important}
[data-layout-version="20261107-controls"] [aria-label="Interactive relay browser screen"]{display:flex!important;align-items:center!important;justify-content:center!important;width:100%!important;height:100%!important;min-height:0!important;padding:0!important;border:0!important;background:transparent!important;overflow:hidden!important}
[data-layout-version="20261107-controls"] [aria-label="Interactive relay browser screen"] img{display:block!important;flex:none!important;width:var(--abit-image-width,auto)!important;height:var(--abit-image-height,auto)!important;max-width:100%!important;max-height:100%!important;object-fit:contain!important;margin:0!important;border-radius:0!important}
[data-layout-version="20261107-controls"] [data-sandbox-input]{max-height:min(180px,35dvh)!important;overflow:auto!important;padding:8px!important}
[data-layout-version="20261107-controls"] [data-sandbox-input][hidden]{display:none!important}
[data-layout-version="20261107-controls"] [data-sandbox-input] textarea{min-height:42px!important;height:48px!important}
[data-layout-version="20261107-controls"][data-expanded="true"],[data-layout-version="20261107-controls"][data-fullscreen="true"]{width:100vw!important}
[data-layout-version="20261107-controls"][data-expanded="true"]>[role="dialog"],[data-layout-version="20261107-controls"][data-fullscreen="true"]>[role="dialog"],[data-layout-version="20261107-controls"]>[role="dialog"]:fullscreen{width:100vw!important;max-width:none!important;height:100dvh!important;border:0!important}
[data-layout-version="20261107-controls"] [data-testid="resize-relay-sandbox-panel"]{position:absolute!important;inset:0 auto 0 -5px!important;width:12px!important;z-index:2!important;cursor:col-resize!important;touch-action:none!important;pointer-events:auto!important}
[data-layout-version="20261107-controls"] [data-testid="resize-relay-sandbox-panel"]:hover,[data-layout-version="20261107-controls"] [data-testid="resize-relay-sandbox-panel"]:focus-visible{background:#60a5fa55!important}
[data-layout-version="20261107-controls"][data-expanded="true"] [data-testid="resize-relay-sandbox-panel"],[data-layout-version="20261107-controls"][data-fullscreen="true"] [data-testid="resize-relay-sandbox-panel"]{display:none!important}
[data-layout-version="20261107-controls"] [data-testid="resize-relay-sandbox"]{display:none!important}
[data-testid="open-relay-sandbox-toolbar"]{display:inline-flex;align-items:center;justify-content:center;gap:5px;flex-shrink:0;min-width:36px;min-height:36px;padding:6px 8px;border-radius:8px;font-size:12px;line-height:20px;color:inherit;background:transparent;border:0;cursor:pointer}
[data-testid="open-relay-sandbox-toolbar"]:hover{background:#80808020}
[data-testid="open-relay-sandbox-toolbar"][hidden]{display:none!important}
[data-testid="open-relay-sandbox-controls"]{padding:4px 10px;font-size:14px;line-height:24px;border:0;border-radius:8px;white-space:nowrap;color:inherit;background:transparent;cursor:pointer}
[data-testid="open-relay-sandbox-controls"]:hover{background:#80808020}
[data-testid="open-relay-sandbox-controls"][aria-pressed="true"]{background:#80808025}
@media(max-width:1023px){[data-testid="relay-sandbox"][data-layout-version="20261107-controls"]{width:100vw!important}[data-layout-version="20261107-controls"] [data-testid="resize-relay-sandbox-panel"]{display:none!important}}
@media(max-width:640px){[data-layout-version="20261107-controls"]>[role="dialog"]>header{padding:8px!important;gap:6px!important}[data-layout-version="20261107-controls"] header>div:last-child{justify-content:flex-end!important}[data-layout-version="20261107-controls"] header p{display:none!important}[data-layout-version="20261107-controls"] header button{min-height:40px!important}[data-layout-version="20261107-controls"] [data-sandbox-status]>span{font-size:11px!important}[data-layout-version="20261107-controls"] [data-sandbox-body]{padding:8px!important}[data-testid="open-relay-sandbox-toolbar"]>span{display:none}}
@media(max-height:550px){[data-layout-version="20261107-controls"] header p{display:none!important}[data-layout-version="20261107-controls"]>[role="dialog"]>header{padding:6px 10px!important}}
`;
  document.head.append(style);
  const text = (el, value) => { if (el && el.textContent !== value) el.textContent = value; };
  const openers = () => [...document.querySelectorAll(openerSelector)].filter(el => !el.disabled && el.isConnected);
  const activeRecord = () => [...records.values()].find(r => r.route === location.pathname && r.root.isConnected);
  const toolbarControls = () => document.querySelector('main nav button[aria-label="Controls"]');
  const limits = () => ({min:Math.min(480, Math.max(320,innerWidth-320)),max:Math.max(320,innerWidth-320)});
  const clamp = width => { const {min,max}=limits();return Math.round(Math.min(max,Math.max(min,width))); };
  function rememberWidth(width) {
    storedWidth = width;
    try { sessionStorage.setItem(widthKey,String(width)); } catch {}
  }
  function openSandbox(trigger) {
    const current=activeRecord();
    if(current){current.fullscreen.focus({preventScroll:true});return;}
    const target=openers().at(-1);
    if(!target)return;
    launchTrigger=trigger;
    // Release the mobile drawer's focus trap before opening the browser panel.
    if(innerWidth<1024 && trigger?.dataset.testid==='open-relay-sandbox-controls'){
      launchTrigger=document.querySelector('[data-testid="open-relay-sandbox-toolbar"]')||trigger;
      trigger.parentElement?.parentElement?.querySelector(':scope > button[aria-label="Close"]')?.click();
    }
    target.click();
  }
  function updateLaunchers() {
    const targets=openers();
    const available=targets.length>0;
    const controls=toolbarControls();
    if(controls && !document.querySelector('[data-testid="open-relay-sandbox-toolbar"]')){
      const button=document.createElement('button');
      button.type='button';button.dataset.testid='open-relay-sandbox-toolbar';
      button.setAttribute('aria-label','Open sandbox');button.title='Open sandbox';
      button.innerHTML='<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M10 4v16m4-10h3m-3 4h3"/></svg><span>Sandbox</span>';
      controls.before(button);
      button.addEventListener('click',()=>openSandbox(button));
    }
    const toolbar=document.querySelector('[data-testid="open-relay-sandbox-toolbar"]');
    if(toolbar){toolbar.hidden=!available;toolbar.disabled=!available;toolbar.setAttribute('aria-expanded',String(!!activeRecord()));}
    for(const close of document.querySelectorAll('button[aria-label="Close"]')){
      if(close.closest('[data-testid="relay-sandbox"]'))continue;
      const header=close.parentElement,strip=header?.firstElementChild;
      if(!strip || strip===close || ![...strip.children].some(n=>n.tagName==='BUTTON'&&['Controls','Files','Overview'].includes(n.textContent.trim())))continue;
      let button=strip.querySelector('[data-testid="open-relay-sandbox-controls"]');
      if(!button && available){
        button=document.createElement('button');button.type='button';
        button.dataset.testid='open-relay-sandbox-controls';button.textContent='Sandbox';button.title='Open the browser sandbox';
        strip.append(button);button.addEventListener('click',()=>openSandbox(button));
      }
      if(button){button.hidden=!available;button.disabled=!available;button.setAttribute('aria-pressed',String(!!activeRecord()));}
    }
  }
  function enhance(root) {
    if(records.has(root))return;
    const panel=root.querySelector('[role="dialog"]');
    const header=panel?.querySelector('header');
    const close=header?.querySelector('[data-testid="close-relay-sandbox"]');
    if(!panel || !header || !close)return;
    for(const old of records.values())if(old.root!==root)old.close.click();
    const anchor=document.createComment('abit-relay-sandbox-controls-portal');
    root.before(anchor);
    const opener=launchTrigger || document.activeElement;
    launchTrigger=null;
    const controller=new AbortController(),options={signal:controller.signal};
    const record={root,panel,anchor,opener,controller,close,route:location.pathname};
    records.set(root,record);
    root.dataset.layoutVersion=VERSION;root.dataset.expanded='false';
    document.body.append(root);
    panel.tabIndex=-1;
    const body=header.nextElementSibling;
    if(body)body.dataset.sandboxBody='';
    const input=body?.lastElementChild;
    let toggle;
    if(input?.querySelector('textarea')){
      input.dataset.sandboxInput='';input.hidden=true;input.id='abit-sandbox-input-'+(++sequence);
      toggle=document.createElement('button');toggle.type='button';
      toggle.dataset.testid='toggle-relay-sandbox-input';toggle.textContent='Browser input';
      toggle.setAttribute('aria-controls',input.id);toggle.setAttribute('aria-expanded','false');
      const status=[...body.children].find(el=>[...el.querySelectorAll('button')].some(b=>b.textContent.trim()==='Refresh screen'));
      if(status){status.dataset.sandboxStatus='';status.insertBefore(toggle,status.lastElementChild);}
      else body.insertBefore(toggle,input);
      toggle.addEventListener('click',()=>{input.hidden=!input.hidden;toggle.setAttribute('aria-expanded',String(!input.hidden));},options);
    }
    let observedScreen=null,frame=null;
    const fitImage=()=>{
      if(!frame?.naturalWidth||!frame?.naturalHeight||!observedScreen?.isConnected)return;
      const width=observedScreen.clientWidth,height=observedScreen.clientHeight;
      if(width<=0||height<=0)return;
      const scale=Math.min(width/frame.naturalWidth,height/frame.naturalHeight);
      // Size the actual image box, not a letterboxed full-size element: the
      // native input handler maps clicks from this exact bounding rectangle.
      frame.style.setProperty('--abit-image-width',Math.max(1,Math.floor(frame.naturalWidth*scale))+'px');
      frame.style.setProperty('--abit-image-height',Math.max(1,Math.floor(frame.naturalHeight*scale))+'px');
    };
    const imageObserver=new ResizeObserver(fitImage);
    record.imageObserver=imageObserver;
    record.decorateScreen=()=>{
      const screen=root.querySelector('[aria-label="Interactive relay browser screen"]');
      if(screen){
        screen.parentElement.dataset.sandboxScreen='';
        if(observedScreen!==screen){imageObserver.disconnect();observedScreen=screen;imageObserver.observe(screen);}
        const image=screen.querySelector('img');
        if(image&&image!==frame){frame=image;frame.addEventListener('load',fitImage,options);}
        fitImage();
      }else {
        imageObserver.disconnect();observedScreen=null;frame=null;
        if(body){const empty=[...body.children].find(n=>n.classList.contains('min-h-[220px]'));if(empty)empty.dataset.sandboxScreen='';}
      }
    };
    record.decorateScreen();
    let expand=[...header.querySelectorAll('button')].find(b=>/^(Expand|Dock right|Restore)$/.test(b.textContent.trim()));
    if(!expand){expand=document.createElement('button');expand.type='button';close.before(expand);}
    expand.dataset.testid='expand-relay-sandbox';
    let fullscreen=header.querySelector('[data-testid="fullscreen-relay-sandbox"]');
    if(!fullscreen){fullscreen=document.createElement('button');fullscreen.type='button';fullscreen.dataset.testid='fullscreen-relay-sandbox';close.before(fullscreen);}
    record.fullscreen=fullscreen;
    const returnControls=document.createElement('button');
    returnControls.type='button';returnControls.dataset.testid='return-relay-sandbox-controls';returnControls.textContent='Controls';
    returnControls.title='Return to chat controls';expand.before(returnControls);
    returnControls.addEventListener('click',()=>{
      close.click();
      // Wait for Svelte's close and the portal's focus restoration first.
      setTimeout(()=>{
        const entry=[...document.querySelectorAll('[data-testid="open-relay-sandbox-controls"]')].find(el=>el.getClientRects().length);
        if(entry){entry.focus({preventScroll:true});return;}
        const controls=toolbarControls();
        if(controls){
          controls.click();
          requestAnimationFrame(()=>document.querySelector('[data-testid="open-relay-sandbox-controls"]')?.focus({preventScroll:true}));
        }
      },0);
    },options);
    const resize=document.createElement('div');
    resize.dataset.testid='resize-relay-sandbox-panel';resize.tabIndex=0;
    resize.setAttribute('role','separator');resize.setAttribute('aria-label','Resize sandbox');
    resize.setAttribute('aria-orientation','vertical');root.prepend(resize);
    let dockWidth=clamp(storedWidth || Math.min(innerWidth*.76,1280));
    function setWidth(width,save=false){
      dockWidth=clamp(width);root.style.setProperty('--abit-sandbox-width',dockWidth+'px');
      const {min,max}=limits();resize.setAttribute('aria-valuemin',String(min));resize.setAttribute('aria-valuemax',String(max));resize.setAttribute('aria-valuenow',String(dockWidth));
      if(save)rememberWidth(dockWidth);
    }
    let dragging=null;
    resize.addEventListener('pointerdown',event=>{
      if(event.button!==0)return;
      event.preventDefault();dragging={x:event.clientX,width:dockWidth};
      resize.setPointerCapture(event.pointerId);
    },options);
    resize.addEventListener('pointermove',event=>{if(dragging)setWidth(dragging.width+dragging.x-event.clientX);},options);
    const endDrag=()=>{if(dragging){rememberWidth(dockWidth);dragging=null;}};
    resize.addEventListener('pointerup',endDrag,options);resize.addEventListener('pointercancel',endDrag,options);
    resize.addEventListener('keydown',event=>{
      const {min,max}=limits();
      const width=event.key==='ArrowLeft'?dockWidth+40:event.key==='ArrowRight'?dockWidth-40:event.key==='Home'?min:event.key==='End'?max:null;
      if(width!==null){event.preventDefault();event.stopImmediatePropagation();setWidth(width,true);}
    },options);
    const full=()=>document.fullscreenElement===panel||root.dataset.fullscreen==='true';
    const modal=()=>full()||root.dataset.expanded==='true'||innerWidth<1024;
    const sync=()=>{
      const isFull=full(),expanded=root.dataset.expanded==='true';
      text(fullscreen,isFull?'Exit full screen':'Full screen');
      fullscreen.setAttribute('aria-label',isFull?'Exit fullscreen sandbox':'View sandbox fullscreen');
      fullscreen.setAttribute('aria-pressed',String(isFull));
      text(expand,expanded?'Dock right':'Expand');expand.disabled=isFull;
      expand.setAttribute('aria-label',expanded?'Dock right':'Expand');
      expand.setAttribute('aria-pressed',String(expanded));
      panel.setAttribute('aria-modal',String(modal()));
      resize.hidden=isFull||expanded||innerWidth<1024;
      resize.style.display=resize.hidden?'none':'';
    };
    setWidth(dockWidth);
    window.addEventListener('resize',()=>{setWidth(storedWidth||dockWidth);sync();},options);
    expand.addEventListener('click',event=>{
      event.preventDefault();event.stopImmediatePropagation();
      root.dataset.expanded=String(root.dataset.expanded!=='true');sync();
    },{...options,capture:true});
    fullscreen.addEventListener('click',async event=>{
      event.preventDefault();event.stopImmediatePropagation();
      if(document.fullscreenElement===panel){await document.exitFullscreen().catch(()=>{});}
      else if(root.dataset.fullscreen==='true'){delete root.dataset.fullscreen;}
      else {
        try {
          if(!panel.requestFullscreen)throw Error('Fullscreen unavailable');
          await panel.requestFullscreen();
          if(!root.isConnected && document.fullscreenElement===panel)await document.exitFullscreen().catch(()=>{});
        } catch {if(root.isConnected)root.dataset.fullscreen='true';}
      }
      if(root.isConnected)sync();
    },{...options,capture:true});
    document.addEventListener('fullscreenchange',sync,options);
    root.addEventListener('keydown',event=>{
      if(event.key==='Escape'){
        event.preventDefault();event.stopImmediatePropagation();
        if(full()||root.dataset.expanded==='true'){
          delete root.dataset.fullscreen;root.dataset.expanded='false';
          if(document.fullscreenElement===panel)void document.exitFullscreen().catch(()=>{});
          sync();expand.focus({preventScroll:true});
        }else close.click();
        return;
      }
      if(event.key==='Tab'){
        const remote=event.target.closest('[aria-label="Interactive relay browser screen"]');
        if(remote)event.stopImmediatePropagation();
        if(!modal())return;
        const items=[...panel.querySelectorAll('button,textarea,[tabindex="0"]')].filter(el=>!el.disabled&&el.getClientRects().length&&getComputedStyle(el).visibility!=='hidden');
        if(event.shiftKey&&(document.activeElement===items[0]||document.activeElement===panel)){event.preventDefault();items.at(-1)?.focus();}
        else if(!event.shiftKey&&(document.activeElement===items.at(-1)||document.activeElement===panel)){event.preventDefault();items[0]?.focus();}
      }
    },{...options,capture:true});
    close.addEventListener('click',()=>{if(document.fullscreenElement===panel)void document.exitFullscreen().catch(()=>{});},options);
    sync();fullscreen.focus({preventScroll:true});
  }
  document.addEventListener('click',event=>{
    const target=event.target instanceof Element?event.target.closest(openerSelector):null;
    if(!target)return;
    const current=activeRecord();
    if(current){event.preventDefault();event.stopImmediatePropagation();current.fullscreen.focus({preventScroll:true});launchTrigger=null;}
  },true);
  let scheduled=false;
  function reconcile(){
    scheduled=false;
    for(const [root,record] of records){
      if(!record.anchor.isConnected||!root.isConnected||record.route!==location.pathname){
        record.controller.abort();record.imageObserver?.disconnect();
        if(document.fullscreenElement===record.panel)void document.exitFullscreen().catch(()=>{});
        if(root.isConnected&&record.anchor.isConnected&&record.route!==location.pathname)record.close.click();
        root.remove();record.anchor.remove();records.delete(root);
        if(record.opener?.isConnected&&record.route===location.pathname)record.opener.focus({preventScroll:true});
      }else record.decorateScreen();
    }
    document.querySelectorAll('[data-testid="relay-sandbox"]').forEach(enhance);
    updateLaunchers();
  }
  const observer=new MutationObserver(()=>{if(!scheduled){scheduled=true;queueMicrotask(reconcile);}});
  observer.observe(document.body,{childList:true,subtree:true});reconcile();
})();
