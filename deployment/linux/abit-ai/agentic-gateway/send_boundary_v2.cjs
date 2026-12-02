'use strict';
// The signed admission arrives after composer setup, immediately before Send.
// Replace and read back the draft before the caller may cross the Send boundary.
const w=require('./wire.cjs');
async function refreshAdmittedPrompt({session,lifecycle,original,expressionFor,
                                      previousProjectId,previousConversationId,
                                      parseProjectId,parseConversationId,
                                      submissionState,sleep}) {
  const admitted=await lifecycle?.sending();
  if(admitted===undefined)return original;
  if(typeof admitted!=='string'||!admitted.trim()||admitted.length>160000)
    throw w.fail('Exact admitted owner route prompt is unavailable; no message sent');
  const replacement=admitted.trim();
  if(replacement===original)return original;
  const current=await session.location().catch(()=>'');
  if(!current||parseProjectId(current)!==previousProjectId||
      parseConversationId(current)!==previousConversationId)
    throw w.fail('ChatGPT changed conversation before owner route refresh; no message sent');
  const refreshed=await session.evaluate(expressionFor(replacement));
  if(!refreshed?.ok)throw w.fail('Admitted owner route prompt could not be composed; no message sent');
  await sleep(300);
  const observed=await submissionState(session);
  if(observed?.text!==replacement||
     parseProjectId(observed?.url||'')!==previousProjectId||
     parseConversationId(observed?.url||'')!==previousConversationId)
    throw w.fail('Admitted owner route prompt readback differed before Send; no message sent');
  return replacement;
}
module.exports={refreshAdmittedPrompt};
