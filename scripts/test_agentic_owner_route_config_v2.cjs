'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {readPinnedFile,loadRelayRouteV2}=require(path.resolve(__dirname,'../deployment/linux/abit-ai/agentic-gateway/route_config_v2.cjs'));
test('operator pins require a private regular file and reject a symlink',()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'orch21-pins-'));
  try{
    const pin=path.join(dir,'pin.json'),link=path.join(dir,'link.json');
    fs.writeFileSync(pin,'{"owner":"fixture"}',{mode:0o600});
    assert.deepEqual(readPinnedFile(pin),{owner:'fixture'});
    fs.symlinkSync(pin,link);assert.throws(()=>readPinnedFile(link));
    fs.writeFileSync(pin,'{"owner":"fixture","owner":"forged"}');
    assert.throws(()=>readPinnedFile(pin));
    fs.chmodSync(pin,0o644);assert.throws(()=>readPinnedFile(pin));
  }finally{fs.rmSync(dir,{recursive:true,force:true})}
});
test('explicit v2 cannot fall back when operator pins are missing',()=>{
  const prior=process.env.ABIT_ORCH21_OWNER_ROUTE_PROTOCOL;
  try{
    process.env.ABIT_ORCH21_OWNER_ROUTE_PROTOCOL='2';assert.throws(()=>loadRelayRouteV2());
    process.env.ABIT_ORCH21_OWNER_ROUTE_PROTOCOL='invalid';assert.throws(()=>loadRelayRouteV2());
  }finally{
    if(prior===undefined)delete process.env.ABIT_ORCH21_OWNER_ROUTE_PROTOCOL;
    else process.env.ABIT_ORCH21_OWNER_ROUTE_PROTOCOL=prior;
  }
});
