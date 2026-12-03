'use strict';
// Fixed operator-owned trust pins. No request, model argument, or URL can select a Core.
const fs=require('node:fs');
const w=require('./wire.cjs');
const RELAY_PIN='/srv/abit-dev-linux/relay-runtime/state/owner-route-v2.json';
const EDGE_PIN='/var/lib/abit-ai-agentic-gateway/owner-routes-v2.json';
function enabled(){
  const mode=process.env.ABIT_ORCH21_OWNER_ROUTE_PROTOCOL;
  if(mode===undefined||mode===''||mode==='1')return false;
  if(mode==='2')return true;
  throw w.fail('Unsupported owner route protocol selection');
}
function readPinnedFile(filename){
  const fd=fs.openSync(filename,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  try{
    const st=fs.fstatSync(fd);
    if(!st.isFile()||st.size<2||st.size>65536||(st.mode&0o077)||
       (typeof process.getuid==='function'&&st.uid!==process.getuid()))
      throw w.fail('Operator owner route pin file is unavailable');
    const raw=fs.readFileSync(fd,'utf8');
    const value=JSON.parse(raw);
    if(!w.object(value)||raw.trim()!==w.canonical(value))
      throw w.fail('Operator owner route pin is invalid or ambiguous');
    return value;
  }finally{fs.closeSync(fd)}
}
function loadRelayRouteV2(){return enabled()?readPinnedFile(RELAY_PIN):null}
function loadEdgeRoutesV2(){return enabled()?readPinnedFile(EDGE_PIN):null}
module.exports={loadRelayRouteV2,loadEdgeRoutesV2,readPinnedFile};
